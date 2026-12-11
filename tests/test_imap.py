import imaplib
import io
import ssl
from contextlib import contextmanager
from unittest.mock import Mock, call

import pytest

from csm.config import DiagnosticError, Settings
from csm.imap import (
    MAX_BYTES,
    BoundedIMAP,
    BoundedStartTLS,
    Fetch,
    Mailbox,
    Session,
    connect,
    fetch_records,
)
from csm.probe import sync_test


def test_fetch_hashable_literal_can_precede_uid():
    wire = [(b"3 (BODY[]<0> {5}", b"a\r\nb\xff"), b" UID 55)"]
    (record,) = fetch_records(wire)
    assert record.uid == 55
    assert record.body == b"a\r\nb\xff"


@pytest.mark.parametrize(
    "reply",
    [
        [(b"4 (BODY[]<0> {5}", b"fail"), b" UID 4)"],
        [(b"4 (BODY[]<0> {4}", b"fail")],
        [b'4 (UID 4 BODY[]<4> "fail")'],
        [b"4 (UID 4 UID 5 FLAGS (\\Seen))"],
    ],
)
def test_invalid_fetch_fails_closed(reply):
    with pytest.raises(DiagnosticError):
        list(fetch_records(reply))


def test_readonly_selection_and_bounded_peek():
    client = Mock()
    client.select.return_value = ("OK", [b"5"])
    responses = {"UIDVALIDITY": [b"99"], "FLAGS": [b"(\\Seen \\Flagged)"]}
    client.response.side_effect = lambda name: (name, responses.get(name, [None]))
    client.uid.side_effect = [
        ("OK", [b"7 (FLAGS (\\Recent))", b"2 (RFC822.SIZE 4 FLAGS (\\Flagged) UID 12)"]),
        ("OK", [(b"2 (BODY[]<0> {4}", b"x\r\n\xff"), b" UID 12)"]),
    ]
    session = Session(client)
    selected = session.select(r"Foo \"a")
    assert selected.uidvalidity == 99
    client.select.assert_called_once_with(r'"Foo \\\"a"', readonly=True)
    record, body = session.fetch_message(12, 6)
    assert record.flags == {r"\flagged"}
    assert body == b"x\r\n\xff"
    assert client.uid.call_args_list == [
        call("FETCH", "12", "(UID RFC822.SIZE FLAGS)"),
        call("FETCH", "12", "(UID BODY.PEEK[]<0.5>)"),
    ]


def test_oversize_never_requests_body():
    client = Mock()
    client.uid.return_value = ("OK", [b"2 (UID 12 FLAGS () RFC822.SIZE 99)"])
    record, body = Session(client).fetch_message(12, 4)
    assert record.size == 99 and body is None
    client.uid.assert_called_once_with("FETCH", "12", "(UID RFC822.SIZE FLAGS)")


@pytest.mark.parametrize(
    "body_response",
    [
        [(b"2 (UID 13 BODY[]<0> {4}", b"data"), b")"],
        [(b"2 (UID 12 BODY[]<0> {3}", b"dat"), b")"],
        [b"2 (UID 12 BODY[]<0> NIL)"],
    ],
)
def test_missing_or_inconsistent_body_does_not_produce_identity(body_response):
    client = Mock()
    client.uid.side_effect = [
        ("OK", [b"2 (UID 12 FLAGS () RFC822.SIZE 4)"]),
        ("OK", body_response),
    ]
    with pytest.raises(DiagnosticError, match="does not match RFC822.SIZE"):
        Session(client).fetch_message(12, 5)


def test_literal_ceiling_applied_before_read(monkeypatch):
    client = object.__new__(BoundedIMAP)
    client.literal_limit = 5
    client.literal_budget = 7
    read = Mock(return_value=b"12345")
    monkeypatch.setattr(imaplib.IMAP4_SSL, "read", read)
    with pytest.raises(imaplib.IMAP4.abort, match="diagnostic limit"):
        client.read(6)
    read.assert_not_called()
    assert client.read(5) == b"12345"
    with pytest.raises(imaplib.IMAP4.abort, match="diagnostic limit"):
        client.read(3)


def test_list_handles_literal_and_quoted_wire_names():
    client = Mock()
    client.list.return_value = (
        "OK",
        [
            rb'(\HasNoChildren) "/" "A \"B\""',
            (rb"() NIL {8}", b"Foo &AB-"),
            b"",
        ],
    )
    assert Session(client).folders() == [
        {"attributes": [r"\hasnochildren"], "delimiter": "/", "wire_name": 'A "B"'},
        {"attributes": [], "delimiter": None, "wire_name": "Foo &AB-"},
    ]
    client.list.assert_called_once_with('""', '"*"')


def test_condstore_uses_tagged_modified_code_and_consumes_stale_codes():
    client = Mock()
    client._simple_command.return_value = ("OK", [b"[MODIFIED 99] stale"])
    client.response.return_value = ("MODIFIED", [None])
    assert Session(client).store(99, ("cura_owner_a",), unchanged=52) == "modified"
    client._simple_command.assert_called_once_with(
        "UID",
        "STORE",
        "99",
        "(UNCHANGEDSINCE 52)",
        "+FLAGS.SILENT",
        "(cura_owner_a)",
    )
    assert client.response.call_args_list == [call("MODIFIED"), call("MODIFIED")]
    client._simple_command.return_value = ("OK", [b"[MODIFIED 100] unexpected"])
    with pytest.raises(DiagnosticError, match="Unexpected MODIFIED UID"):
        Session(client).store(99, ("cura_owner_a",), unchanged=52)


def test_condstore_select_activates_and_reads_modseq():
    client = Mock()

    def select_reply(*_):
        client.untagged_responses.update(
            {"OK": [b"[HIGHESTMODSEQ 50]"], "UIDVALIDITY": [b"9"], "PERMANENTFLAGS": [rb"(\*)"]}
        )
        return "OK", [b"Selected"]

    client._simple_command.side_effect = select_reply
    client.response.side_effect = lambda name: (name, client.untagged_responses.get(name, [None]))
    selected = Session(client).select("TEST", readonly=False, condstore=True)
    client._simple_command.assert_called_once_with("SELECT", '"TEST"', "(CONDSTORE)")
    assert client.state == "SELECTED" and not client.is_readonly
    assert selected.highestmodseq == 50 and selected.permanentflags == {r"\*"}


def test_store_removes_only_csm_flags():
    client = Mock()
    client.uid.return_value = ("OK", [None])
    assert Session(client).store(99, ("cura_status_open",), add=False) == "applied"
    client.uid.assert_called_once_with("STORE", "99", "-FLAGS.SILENT", "(cura_status_open)")
    with pytest.raises(DiagnosticError):
        Session(client).store(99, (r"\Deleted",), add=True)


def test_fixture_appends_real_foreign_flag_and_searches_for_only_synthetic_reference():
    client = Mock()
    client.append.return_value = ("OK", [None])
    client.uid.return_value = ("OK", [b"42"])
    session = Session(client)
    session.append("TEST", b"fixture")
    client.append.assert_called_once_with(
        '"TEST"',
        r"(\Flagged diagnostic-foreign)",
        None,
        b"fixture",
    )
    assert session.fixture_uid("<synthetic@example.test>") == 42
    client.uid.assert_called_once_with(
        "SEARCH",
        None,
        "HEADER",
        "Message-ID",
        '"<synthetic@example.test>"',
    )
    client.uid.return_value = ("OK", [b"42 43"])
    with pytest.raises(DiagnosticError, match="exactly one"):
        session.fixture_uid("<synthetic@example.test>")


def test_connection_checks_tls_and_masks_auth_failure(monkeypatch):
    client = Mock(state="NONAUTH")
    client.login.side_effect = imaplib.IMAP4.error("server echoed user and password")
    factory = Mock(return_value=client)
    monkeypatch.setattr("csm.imap.BoundedIMAP", factory)
    with pytest.raises(DiagnosticError, match="^IMAP authentication failed\\.$"):
        with connect(Settings("mail.example.test", "login"), "password"):
            pytest.fail("Must not enter session")
    context = factory.call_args.kwargs["ssl_context"]
    assert context.check_hostname and context.verify_mode.name == "CERT_REQUIRED"
    assert client.debug == 0
    client.login.assert_called_once_with('"login"', "password")
    client.logout.assert_called_once()


def test_oversize_limit_fails_before_network():
    client = Mock()
    with pytest.raises(DiagnosticError, match="fetch limit"):
        Session(client).fetch_message(1, MAX_BYTES + 1)
    assert not client.mock_calls


def test_conditional_replacement_preserves_foreign_permanent_flags_but_not_recent():
    client = Mock()
    client._simple_command.return_value = ("OK", [b"STORE completed"])
    client.response.return_value = ("MODIFIED", [None])
    snapshot = Fetch(
        42,
        flags=frozenset({r"\Flagged", r"\Recent", "Foreign.Tag", "CURA_STATUS_OPEN"}),
        modseq=9,
    )
    mailbox = Mailbox(33, frozenset({r"\Flagged", r"\*", "Foreign.Tag"}), 9, 1)
    assert (
        Session(client).replace_flags(
            snapshot,
            mailbox,
            add="cura_status_waiting",
            drop="cura_status_open",
        )
        == "applied"
    )
    client._simple_command.assert_called_once_with(
        "UID",
        "STORE",
        "42",
        "(UNCHANGEDSINCE 9)",
        "FLAGS.SILENT",
        r"(\flagged cura_status_waiting foreign.tag)",
    )
    client.uid.assert_not_called()


@pytest.mark.parametrize("foreign", [r"\Draft", "foreign", "bad(flag"])
def test_full_replacement_refuses_nonpermanent_or_invalid_foreign_flags(foreign):
    client = Mock()
    mailbox = Mailbox(33, frozenset({"cura_status_open", "cura_status_waiting", "bad(flag"}), 9, 1)
    snapshot = Fetch(42, flags=frozenset({foreign, "cura_status_open"}), modseq=9)
    with pytest.raises(DiagnosticError, match="Refusing replacement"):
        Session(client).replace_flags(
            snapshot,
            mailbox,
            add="cura_status_waiting",
            drop="cura_status_open",
        )
    assert not client.mock_calls


def test_starttls_is_verified_and_precedes_login(monkeypatch):
    steps = Mock()
    client = Mock(state="NONAUTH", starttls=steps.starttls, login=steps.login)
    client.starttls.return_value = ("OK", [None])
    client.login.return_value = ("OK", [None])
    factory = Mock(return_value=client)
    monkeypatch.setattr("csm.imap.BoundedStartTLS", factory)
    with connect(Settings("mail.example.test", "login", tls="starttls"), "password"):
        assert steps.mock_calls == [
            call.starttls(ssl_context=steps.starttls.call_args.kwargs["ssl_context"]),
            call.login('"login"', "password"),
        ]
    context = steps.starttls.call_args.kwargs["ssl_context"]
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    factory.assert_called_once_with("mail.example.test", 143, timeout=15)


@pytest.mark.parametrize(
    "state,error",
    [
        ("NONAUTH", ssl.SSLCertVerificationError("expired")),
        ("NONAUTH", imaplib.IMAP4.error("STARTTLS rejected")),
        ("AUTH", None),
    ],
)
def test_no_authentication_after_failed_or_unsafe_starttls(monkeypatch, state, error):
    client = Mock(state=state)
    client.starttls.side_effect = error
    monkeypatch.setattr("csm.imap.BoundedStartTLS", Mock(return_value=client))
    with pytest.raises(DiagnosticError, match="STARTTLS"):
        with connect(Settings("mail.example.test", "login", tls="starttls"), "password"):
            pytest.fail("Must not authenticate")
    client.login.assert_not_called()
    if state == "AUTH":
        client.starttls.assert_not_called()


def test_oversized_quoted_body_is_rejected_before_unquoting(monkeypatch):
    unquote = Mock()
    monkeypatch.setattr("csm.imap._unquote", unquote)
    with pytest.raises(DiagnosticError, match="body exceeds"):
        list(fetch_records([rb'2 (UID 12 BODY[]<0> "abcdef")'], body_limit=4))
    unquote.assert_not_called()


class ScriptSocket:
    """A fake byte stream driven by actual imaplib commands; no socket is opened."""

    def __init__(self, body_reply=b"", *, select_codes=b"", select_tagged=b"complete"):
        self.pending = bytearray(b"* PREAUTH Scripted server\r\n")
        self.body_reply = body_reply
        self.select_codes = select_codes
        self.select_tagged = select_tagged
        self.commands = []

    def recv(self, count):
        data = bytes(self.pending[:count])
        del self.pending[:count]
        return data

    def makefile(self, _):
        class File(io.RawIOBase):
            def readable(self):
                return True

            def readinto(outer, target):
                data = self.recv(len(target))
                target[: len(data)] = data
                return len(data)

        return io.BufferedReader(File())

    def sendall(self, line):
        tag, command = line.strip().split(b" ", 1)
        self.commands.append(command)
        completion = b"complete"
        if command == b"CAPABILITY":
            payload = b"* CAPABILITY IMAP4rev1 CONDSTORE\r\n"
        elif command.startswith(b'CREATE "CSM-Diagnose-'):
            payload = b""
        elif command.startswith(b'SELECT "') and command.endswith(b'" (CONDSTORE)'):
            payload = (
                b"* 0 EXISTS\r\n* OK [UIDVALIDITY 7] Test mailbox\r\n"
                rb"* OK [PERMANENTFLAGS (\*)] Arbitrary keywords"
                b"\r\n" + self.select_codes
            )
            completion = self.select_tagged
        elif command == b'EXAMINE "TEST"':
            payload = b"* 1 EXISTS\r\n* OK [UIDVALIDITY 7] Test mailbox\r\n"
        elif command == b"UID FETCH 12 (UID RFC822.SIZE FLAGS)":
            payload = b"* 1 FETCH (UID 12 RFC822.SIZE 4 FLAGS (\\Flagged))\r\n"
        elif command == b"UID FETCH 12 (UID BODY.PEEK[]<0.5>)":
            payload = self.body_reply
        else:
            pytest.fail(f"Unexpected command: {command}")
        self.pending.extend(payload + tag + b" OK " + completion + b"\r\n")


@pytest.mark.parametrize(
    "response",
    [
        b'* 1 FETCH (BODY[]<0> {4}\r\na"\\b UID 12)\r\n',
        rb'* 1 FETCH (UID 12 BODY[]<0> "a\"\\b")' + b"\r\n",
    ],
)
def test_real_imaplib_parses_quoted_and_literal_responses_without_network(monkeypatch, response):
    monkeypatch.setattr(BoundedStartTLS, "_create_socket", lambda *_: ScriptSocket(response))
    session = Session(BoundedStartTLS("mail.example.test"))
    assert session.select("TEST").uidvalidity == 7
    metadata, body = session.fetch_message(12, 16)
    assert metadata.flags == {r"\flagged"} and body == b'a"\\b'


def test_real_imaplib_enforces_fetch_line_bound(monkeypatch):
    response = b'* 1 FETCH (UID 12 BODY[]<0> "' + b"x" * 17_000 + b'")\r\n'
    monkeypatch.setattr(BoundedStartTLS, "_create_socket", lambda *_: ScriptSocket(response))
    session = Session(BoundedStartTLS("mail.example.test"))
    session.select("TEST")
    with pytest.raises(imaplib.IMAP4.abort, match="response line exceeds"):
        session.fetch_message(12, 16)


def test_real_imaplib_accepts_explicit_untagged_nomodseq(monkeypatch):
    stream = ScriptSocket(select_codes=b"* OK [NOMODSEQ] No persistent mod-sequences\r\n")
    monkeypatch.setattr(BoundedStartTLS, "_create_socket", lambda *_: stream)
    session = Session(BoundedStartTLS("mail.example.test"))
    selected = session.select("TEST", readonly=False, condstore=True)
    assert selected.highestmodseq is None


@pytest.mark.parametrize(
    ("codes", "tagged"),
    [
        (b"", b"complete"),
        (b"* OK [HIGHESTMODSEQ]\r\n", b"complete"),
        (b"* OK [HIGHESTMODSEQ 0]\r\n", b"complete"),
        (b"* OK [HIGHESTMODSEQ 9223372036854775808]\r\n", b"complete"),
        (b"* OK [NOMODSEQ 1]\r\n", b"complete"),
        (b"* OK [NOMODSEQ]\r\n* OK [HIGHESTMODSEQ 50]\r\n", b"complete"),
        (b"* OK [NOMODSEQ]\r\n* OK [NOMODSEQ]\r\n", b"complete"),
        (b"* NO [NOMODSEQ]\r\n", b"complete"),
        (b"", b"[NOMODSEQ] complete"),
        (b"* OK [NOMODSEQ]\r\n", b"[HIGHESTMODSEQ 50] complete"),
    ],
)
def test_bad_condstore_selection_fails_probe_before_append_or_store(monkeypatch, codes, tagged):
    stream = ScriptSocket(select_codes=codes, select_tagged=tagged)
    monkeypatch.setattr(BoundedStartTLS, "_create_socket", lambda *_: stream)

    @contextmanager
    def connect():
        yield Session(BoundedStartTLS("mail.example.test"))

    report = sync_test(connect, 1, confirmed=True)
    assert report["result"] == "failed"
    assert "CONDSTORE selection" in report["error"]
    assert report["cleanup"] == "retained-for-manual-cleanup"
    assert [command.split(b" ", 1)[0] for command in stream.commands] == [
        b"CAPABILITY",
        b"CAPABILITY",
        b"CREATE",
        b"SELECT",
    ]
