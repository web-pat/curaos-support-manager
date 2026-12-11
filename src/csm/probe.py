"""Disposable-mailbox checks; never write to the configured mailbox."""

import secrets
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass

from .config import DiagnosticError
from .imap import FOREIGN_FLAG, Fetch, Mailbox, Session
from .message import ID_PREFIX, OWNER_PREFIX, STATUS_PREFIX, WORKFLOW_PREFIXES, identity, ticket_id

DEFAULT_KEYWORDS = 32
MAX_KEYWORDS = 48
Connector = Callable[[], AbstractContextManager[Session]]

_OPEN = STATUS_PREFIX + "open"
_WAITING = STATUS_PREFIX + "waiting"
_OWNER = OWNER_PREFIX + "diagnostic"
_STALE = OWNER_PREFIX + "stale"
_SEED = frozenset({r"\flagged", FOREIGN_FLAG})


def _fixture(message_id: str) -> bytes:
    return (
        "From: diagnostic@example.test\r\n"
        "To: diagnostic@example.test\r\n"
        f"Message-ID: {message_id}\r\n"
        "Subject: Disposable CSM IMAP diagnostic fixture\r\n"
        "\r\n"
        "This synthetic message is safe to remove.\r\n"
    ).encode("ascii")


def _mutable(snapshot: Fetch) -> frozenset[str]:
    if snapshot.flags is None:
        raise DiagnosticError("Missing test fixture flags.")
    return frozenset(flag.lower() for flag in snapshot.flags) - {r"\recent"}


def _check_flags(snapshot: Fetch, expected: frozenset[str]) -> None:
    if _mutable(snapshot) != expected:
        raise DiagnosticError("Test flags differed from the expected full flag set.")


def _same_reference(
    selected: Mailbox, original: Mailbox, session: Session, reference: "Reference"
) -> None:
    if (
        selected.uidvalidity != original.uidvalidity
        or session.fixture_uid(reference.message_id) != reference.uid
    ):
        raise DiagnosticError("Test fixture UID or UIDVALIDITY changed.")


def _require_applied(result: str) -> None:
    if result != "applied":
        raise DiagnosticError("Expected fixture keyword change was not applied.")


@dataclass
class Reference:
    uid: int
    message_id: str
    id_keyword: str
    expected: frozenset[str]


def _append(
    writer: Session, name: str, message_id: str, references: dict[int, Reference]
) -> Reference:
    fixture = _fixture(message_id)
    writer.append(name, fixture)
    uid = writer.fixture_uid(message_id)
    if uid in references:
        raise DiagnosticError("A synthetic reference unexpectedly reused a UID.")
    snapshot, raw = writer.fetch_message(uid, len(fixture) + 1)
    if raw != fixture:
        raise DiagnosticError("Returned fixture bytes differ from the appended message.")
    expected = _mutable(snapshot)
    if (
        not _SEED <= expected
        or r"\seen" in expected
        or any(flag.startswith(WORKFLOW_PREFIXES) for flag in expected)
    ):
        raise DiagnosticError("New fixture did not retain the expected unrelated flags.")
    id_keyword = ID_PREFIX + ticket_id(raw)
    if any(id_keyword.lower() == ref.id_keyword.lower() for ref in references.values()):
        raise DiagnosticError("Synthetic references unexpectedly produced the same ticket ID.")
    reference = references[uid] = Reference(uid, message_id, id_keyword, expected)
    return reference


def sync_test(
    connect: Connector, keywords: int = DEFAULT_KEYWORDS, *, confirmed: bool = False
) -> dict:
    if not confirmed:
        raise DiagnosticError("sync-test requires explicit permission to write.")
    if type(keywords) is not int or not 1 <= keywords <= MAX_KEYWORDS:
        raise DiagnosticError(f"Keyword test count must be between 1 and {MAX_KEYWORDS}.")
    token = secrets.token_hex(12)
    name = f"CSM-Diagnose-{token}"
    report = {
        "mailbox": name,
        "cleanup": "creation-unconfirmed-check-manually",
        "result": "failed",
        "reconnect": "not-checked",
    }
    references: dict[int, Reference] = {}
    try:
        with connect() as writer:
            advertised = "CONDSTORE" in writer.capabilities()
            writer.create(name)
            report["cleanup"] = "retained-for-manual-cleanup"
            original = writer.select(name, readonly=False, condstore=advertised)
            if original.messages != 0:
                raise DiagnosticError("New test mailbox was not reported empty.")
            conditional = advertised and original.highestmodseq is not None
            report["condstore"] = (
                "not-advertised"
                if not advertised
                else "mailbox-unavailable"
                if not conditional
                else "not-yet-verified"
            )
            if r"\*" not in original.permanentflags:
                raise DiagnosticError("Test mailbox does not advertise arbitrary permanent flags.")
            main_id = f"<{token}-workflow@example.test>"
            reference = _append(writer, name, main_id, references)
            report["fixture_sha256"] = identity(_fixture(main_id))["sha256"]
            report["fixture_ticket_id"] = reference.id_keyword.removeprefix(ID_PREFIX)
            report["uidvalidity"] = original.uidvalidity
            with connect() as observer:
                selected = observer.select(name, readonly=not conditional, condstore=conditional)
                _same_reference(selected, original, observer, reference)
                if conditional and selected.highestmodseq is None:
                    raise DiagnosticError("Second session could not activate CONDSTORE.")
                _workflow(writer, observer, original, selected, reference, conditional, report)
                capacity = {
                    "requested": keywords,
                    "verified": 0,
                    "outcome": "in-progress",
                    "reconnect": {"verified": 0, "outcome": "not-checked"},
                }
                report["additional_keywords"] = capacity
                _capacity(writer, observer, name, token, references, conditional, capacity)

            with connect() as reconnected:
                selected = reconnected.select(name)
                report["reconnect"] = "failed"
                _same_reference(selected, original, reconnected, reference)
                _check_flags(reconnected.fetch_flags(reference.uid), reference.expected)
                reconnect = capacity["reconnect"]
                reconnect["outcome"] = "failed"
                for other in references.values():
                    if other.uid == reference.uid:
                        continue
                    _same_reference(selected, original, reconnected, other)
                    _check_flags(reconnected.fetch_flags(other.uid), other.expected)
                    if other.id_keyword.lower() in other.expected:
                        reconnect["verified"] += 1
                reconnect["outcome"] = "verified"
                report["reconnect"] = "verified"
        report["result"] = "passed"
    except DiagnosticError as error:
        report["error"] = str(error)
    except KeyboardInterrupt:
        report.update(result="interrupted", error="Interrupted by operator.")
    return report


def _workflow(
    writer: Session,
    observer: Session,
    original: Mailbox,
    selected: Mailbox,
    reference: Reference,
    conditional: bool,
    report: dict,
) -> None:
    uid = reference.uid
    baseline = writer.fetch_flags(uid, condstore=conditional)
    _check_flags(baseline, reference.expected)
    _check_flags(observer.fetch_flags(uid, condstore=conditional), reference.expected)
    initial_keywords = (reference.id_keyword, _OPEN, _OWNER)
    _require_applied(writer.store(uid, initial_keywords, unchanged=baseline.modseq))
    reference.expected |= {flag.lower() for flag in initial_keywords}
    original_a = writer.fetch_flags(uid, condstore=conditional)
    original_b = observer.fetch_flags(uid, condstore=conditional)
    _check_flags(original_a, reference.expected)
    _check_flags(original_b, reference.expected)
    if conditional:
        if original_a.modseq is None or original_a.modseq != original_b.modseq:
            raise DiagnosticError("Sessions disagree on the initial workflow MODSEQ.")
        _require_applied(writer.replace_flags(original_a, original, add=_WAITING, drop=_OPEN))
        report["transition"] = "conditional-atomic"
        reference.expected = (reference.expected - {_OPEN}) | {_WAITING}
        observed = observer.fetch_flags(uid, condstore=True)
        _check_flags(observed, reference.expected)
        if observed.modseq is None or observed.modseq <= original_a.modseq:
            raise DiagnosticError("MODSEQ did not increase after the workflow transition.")
        # This stale full replacement would restore `open` and remove `waiting`.
        stale = observer.replace_flags(original_b, selected, add=_STALE, drop=_OWNER)
        if stale != "modified":
            raise DiagnosticError("A stale conditional flag replacement did not report MODIFIED.")
        report["condstore"] = "stale-write-rejected"
    else:
        # Deltas guard unrelated flags without a conditional snapshot, but are not atomic.
        report["transition"] = "best-effort-non-atomic"
        _require_applied(writer.store(uid, (_OPEN,), add=False))
        reference.expected -= {_OPEN}
        _check_flags(writer.fetch_flags(uid), reference.expected)
        _require_applied(writer.store(uid, (_WAITING,)))
        reference.expected |= {_WAITING}
    _check_flags(writer.fetch_flags(uid, condstore=conditional), reference.expected)
    _check_flags(observer.fetch_flags(uid, condstore=conditional), reference.expected)
    report["flag_sync"] = "visible-in-two-sessions"


def _capacity(
    writer: Session,
    observer: Session,
    name: str,
    token: str,
    references: dict[int, Reference],
    conditional: bool,
    result: dict,
) -> None:
    for index in range(1, result["requested"] + 1):
        message_id = f"<{token}-capacity-{index:02}@example.test>"
        reference = _append(writer, name, message_id, references)
        uid = reference.uid
        if observer.fixture_uid(message_id) != uid:
            raise DiagnosticError("Sessions disagree on the synthetic reference UID.")
        baseline = writer.fetch_flags(uid, condstore=conditional)
        _check_flags(baseline, reference.expected)
        outcome = writer.store(uid, (reference.id_keyword,), unchanged=baseline.modseq)
        if outcome == "modified":
            raise DiagnosticError("Fixture changed unexpectedly during the capacity probe.")
        local = writer.fetch_flags(uid, condstore=conditional)
        remote = observer.fetch_flags(uid, condstore=conditional)
        keyword = reference.id_keyword.lower()
        present = keyword in _mutable(local)
        if present != (keyword in _mutable(remote)):
            result["outcome"] = "visibility-mismatch"
            raise DiagnosticError("Sessions disagreed on an added ID keyword.")
        if outcome == "rejected" and present:
            raise DiagnosticError("A rejected STORE nevertheless changed the fixture.")
        if present:
            reference.expected |= {keyword}
        _check_flags(local, reference.expected)
        _check_flags(remote, reference.expected)
        if not present:
            result["outcome"] = "server-rejected" if outcome == "rejected" else "not-retained"
            return
        result["verified"] += 1
    result["outcome"] = "requested-bound-reached"
