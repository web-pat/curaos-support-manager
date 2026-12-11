import re
from contextlib import contextmanager

import pytest

from csm.config import DiagnosticError
from csm.imap import FOREIGN_FLAG, Fetch, Mailbox
from csm.message import ID_PREFIX, ticket_id
from csm.probe import sync_test


class FakeServer:
    def __init__(
        self,
        *,
        extension="available",
        capacity=48,
        overflow="rejected",
        unsafe=False,
        wrong_reconnect=False,
        lose_id=False,
        create_fails=False,
        unrelated_message=False,
        nonpermanent=False,
    ):
        self.extension = extension
        self.capacity = capacity
        self.overflow = overflow
        self.unsafe = unsafe
        self.wrong_reconnect = wrong_reconnect
        self.lose_id = lose_id
        self.create_fails = create_fails
        self.unrelated_message = unrelated_message
        self.nonpermanent = nonpermanent
        self.active = set()
        self.calls = []
        self.sessions = 0
        self.name = None
        self.messages = {}

    @contextmanager
    def connect(self):
        self.sessions += 1
        session = FakeSession(self, self.sessions)
        self.active.add(session.number)
        try:
            yield session
        finally:
            self.active.remove(session.number)


class FakeSession:
    def __init__(self, server, number):
        self.server = server
        self.number = number
        self.selected = None
        self.readonly = None

    def capabilities(self):
        return [] if self.server.extension == "absent" else ["CONDSTORE"]

    def create(self, mailbox):
        assert self.server.name is None and mailbox.startswith("CSM-Diagnose-")
        self.server.calls.append(("CREATE", mailbox))
        if self.server.create_fails:
            raise DiagnosticError("No affirmative creation response.")
        self.server.name = mailbox
        if self.server.unrelated_message:
            self.server.messages[1] = None

    def select(self, mailbox, *, readonly=True, condstore=False):
        assert mailbox == self.server.name
        self.selected = mailbox
        self.readonly = readonly
        self.server.calls.append(("SELECT", self.number, readonly, condstore))
        validity = 8 if self.number == 3 and self.server.wrong_reconnect else 7
        return Mailbox(
            validity,
            frozenset({r"\*", r"\flagged"}),
            100 if condstore and self.server.extension == "available" else None,
            len(self.server.messages),
        )

    def append(self, mailbox, fixture):
        assert mailbox == self.server.name
        message_id = re.search(rb"Message-ID: (<.*>)\r\n", fixture)[1].decode("ascii")
        uid = 34 + len(self.server.messages)
        self.server.calls.append(("APPEND", uid, mailbox))
        flags = {r"\Flagged", FOREIGN_FLAG, "other-client-keyword"}
        if self.server.nonpermanent:
            flags.add(r"\Draft")
        self.server.messages[uid] = (message_id, fixture, flags, 100)

    def fixture_uid(self, message_id):
        assert self.selected == self.server.name
        return next(uid for uid, msg in self.server.messages.items() if msg[0] == message_id)

    def fetch_message(self, uid, limit):
        raw = self.server.messages[uid][1]
        assert limit > len(raw)
        return self.fetch_flags(uid), raw

    def fetch_flags(self, uid, *, condstore=False):
        _, _, flags, modseq = self.server.messages[uid]
        observed = set(flags)
        if self.number == 1:  # RECENT is intentionally different across IMAP sessions.
            observed.add(r"\Recent")
        if self.number == 3 and self.server.lose_id and uid == 35:
            observed = {flag for flag in observed if not flag.startswith(ID_PREFIX)}
        return Fetch(uid, flags=frozenset(observed), modseq=modseq if condstore else None)

    def store(self, uid, flags, *, add=True, unchanged=None):
        assert not self.readonly and self.server.active == {1, 2}
        self.server.calls.append(("STORE", self.number, uid, flags, add, unchanged))
        msg_id, raw, current, modseq = self.server.messages[uid]
        # RFC 7162 may allow stale per-flag deltas on unrelated flags. Deliberately
        # allow them here; the conflict check must use a stale full replacement.
        if any(flag.startswith(ID_PREFIX) for flag in flags) and uid - 34 > self.server.capacity:
            return self.server.overflow
        if add:
            current.update(flags)
        else:
            current.difference_update(flags)
        self.server.messages[uid] = msg_id, raw, current, modseq + 1
        return "applied"

    def replace_flags(self, snapshot, mailbox, *, add, drop):
        assert not self.readonly and self.server.active == {1, 2}
        uid = snapshot.uid
        self.server.calls.append(("REPLACE", self.number, uid, add, drop, snapshot.modseq))
        msg_id, raw, _, modseq = self.server.messages[uid]
        if snapshot.modseq < modseq and not self.server.unsafe:
            return "modified"
        flags = {flag.lower() for flag in snapshot.flags} - {r"\recent", drop.lower()}
        if any(flag.startswith("\\") and flag not in mailbox.permanentflags for flag in flags):
            raise DiagnosticError("Refusing replacement: snapshot has a non-permanent flag.")
        self.server.messages[uid] = msg_id, raw, flags | {add}, modseq + 1
        return "applied"


def test_condstore_transition_and_distinct_ids_on_individual_references():
    server = FakeServer()
    report = sync_test(server.connect, 32, confirmed=True)
    assert report["result"] == "passed", report
    assert report["condstore"] == "stale-write-rejected"
    assert report["transition"] == "conditional-atomic"
    assert report["flag_sync"] == "visible-in-two-sessions"
    assert report["reconnect"] == "verified"
    assert report["additional_keywords"] == {
        "requested": 32,
        "verified": 32,
        "outcome": "requested-bound-reached",
        "reconnect": {"verified": 32, "outcome": "verified"},
    }
    main = server.messages[34][2]
    assert {r"\flagged", FOREIGN_FLAG, "other-client-keyword", "cura_status_waiting"} <= main
    assert not main & {"cura_status_open", "cura_owner_stale", r"\recent"}
    assert [call[:2] for call in server.calls if call[0] == "REPLACE"] == [
        ("REPLACE", 1),
        ("REPLACE", 2),
    ]
    assert len(server.messages) == 33
    expected_ids = set()
    for _, raw, flags, _ in server.messages.values():
        expected = ID_PREFIX + ticket_id(raw)
        assert [flag.lower() for flag in flags if flag.startswith(ID_PREFIX)] == [expected.lower()]
        expected_ids.add(expected)
    assert len(expected_ids) == 33
    assert report["fixture_ticket_id"] == ticket_id(server.messages[34][1])
    assert report["cleanup"] == "retained-for-manual-cleanup"
    assert server.name == report["mailbox"]


@pytest.mark.parametrize(
    ("extension", "condstore", "overflow", "outcome"),
    [
        ("absent", "not-advertised", "rejected", "server-rejected"),
        ("nomodseq", "mailbox-unavailable", "applied", "not-retained"),
    ],
)
def test_best_effort_and_observed_capacity_limit(extension, condstore, overflow, outcome):
    server = FakeServer(extension=extension, capacity=2, overflow=overflow)
    report = sync_test(server.connect, 8, confirmed=True)
    assert report["result"] == "passed", report
    assert report["condstore"] == condstore
    assert report["transition"] == "best-effort-non-atomic"
    assert report["additional_keywords"] == {
        "requested": 8,
        "verified": 2,
        "outcome": outcome,
        "reconnect": {"verified": 2, "outcome": "verified"},
    }
    assert all(call[-1] is None for call in server.calls if call[0] == "STORE")
    assert not any(call[0] == "REPLACE" for call in server.calls)
    assert ("SELECT", 2, True, False) in server.calls


@pytest.mark.parametrize("failure", ["unsafe", "wrong_reconnect", "nonpermanent"])
def test_probe_reports_failures_leaving_mailbox_for_manual_cleanup(failure):
    server = FakeServer(**{failure: True})
    report = sync_test(server.connect, 1, confirmed=True)
    assert report["result"] == "failed"
    assert report["cleanup"] == "retained-for-manual-cleanup"
    assert server.name == report["mailbox"]


def test_reconnect_id_loss_is_distinct_from_initial_capacity():
    server = FakeServer(lose_id=True)
    report = sync_test(server.connect, 2, confirmed=True)
    assert report["result"] == "failed"
    assert report["additional_keywords"] == {
        "requested": 2,
        "verified": 2,
        "outcome": "requested-bound-reached",
        "reconnect": {"verified": 0, "outcome": "failed"},
    }


def test_uncertain_create_is_reported_with_exact_candidate_name():
    server = FakeServer(create_fails=True)
    report = sync_test(server.connect, 1, confirmed=True)
    assert report["cleanup"] == "creation-unconfirmed-check-manually"
    assert server.calls == [("CREATE", report["mailbox"])]


def test_does_not_append_if_new_folder_has_unexpected_message():
    server = FakeServer(unrelated_message=True)
    report = sync_test(server.connect, 1, confirmed=True)
    assert report["result"] == "failed"
    assert not any(action == "APPEND" for action, *_ in server.calls)


def test_no_session_without_explicit_permission():
    server = FakeServer()
    with pytest.raises(DiagnosticError, match="permission"):
        sync_test(server.connect)
    assert server.sessions == 0
