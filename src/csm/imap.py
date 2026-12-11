"""Strict, small IMAP adapter. Non-public imaplib command APIs are isolated here."""

import imaplib
import re
import ssl
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass

from .config import DiagnosticError, Settings, printable_ascii
from .message import diagnostic_keyword

DEFAULT_MAX_BYTES = 64 * 1024
MAX_BYTES = 1024 * 1024
MAX_UID = 2**32 - 1
_LINE_LIMIT = 1_000_000
_FETCH_FRAMING = 16 * 1024
_NUMBER = re.compile(rb"[0-9]{1,20}")
_FLAG = re.compile(rb"[!-~]+")
_QUOTED = rb'"(?:[^"\\\x00\r\n]|\\["\\])*"'
_STRING = rb"(?:" + _QUOTED + rb"|[^ ()\"\r\n]+)"
_LIST = re.compile(rb"\(([^()]*)\) (NIL|" + _QUOTED + rb") (" + _STRING + rb")", re.I)
_LITERAL = re.compile(rb"\{([0-9]{1,10})\}$")
_FETCH_START = re.compile(rb"[1-9][0-9]* \(")
_ATTR = re.compile(rb"(UID|FLAGS|RFC822\.SIZE|MODSEQ|BODY\[\]<0>) ", re.I)
_STORE_FLAG = re.compile(r"(?:\\[A-Za-z]+|[^\x00-\x20\x7f-\uffff(){%*\"\\\]]+)", re.ASCII)
_SELECT_MODSEQ = re.compile(rb"\[(?:HIGHESTMODSEQ|NOMODSEQ)(?=[\x00-\x20\]]|$)", re.I)
FOREIGN_FLAG = "diagnostic-foreign"


class _BoundedResponses:
    """Prevent overlarge literals from reaching imaplib's buffer; disable wire logs."""

    literal_limit = MAX_BYTES
    literal_budget = MAX_BYTES * 2
    line_limit = _LINE_LIMIT

    def readline(self):
        # 3.11–3.13 use a file object; newer imaplib shares a buffer with literal reads.
        if not hasattr(self, "_readbuf"):
            data = self.file.readline(self.line_limit + 1)
        else:
            parts = bytearray()
            while len(parts) <= self.line_limit:
                remaining = self.line_limit + 1 - len(parts)
                if self._readbuf:
                    chunk = self._readbuf.pop(0)
                    if not chunk:
                        continue  # imaplib.read() may leave an empty sentinel.
                else:
                    chunk = self.sock.recv(min(8192, remaining))
                    if not chunk:
                        break
                end = chunk.find(b"\n", 0, remaining) + 1
                if end:
                    parts.extend(chunk[:end])
                    if end < len(chunk):
                        self._readbuf.insert(0, chunk[end:])
                    break
                parts.extend(chunk[:remaining])
            data = bytes(parts)
        if len(data) > self.line_limit:
            raise self.abort("IMAP response line exceeds the diagnostic limit")
        return data

    def read(self, size):
        if size > self.literal_limit or size > self.literal_budget:
            raise self.abort("IMAP literal exceeds the diagnostic limit")
        self.literal_budget -= size
        data = super().read(size)
        if len(data) != size:
            raise self.abort("Incomplete IMAP literal")
        return data

    def _log(self, line):
        pass

    def _mesg(self, line, *args):
        pass


class BoundedIMAP(_BoundedResponses, imaplib.IMAP4_SSL):
    """Implicit TLS IMAP with bounded responses."""


class BoundedStartTLS(_BoundedResponses, imaplib.IMAP4):
    """IMAP that can be upgraded with the standard library's verified STARTTLS."""

    _upgrading = False

    def starttls(self, ssl_context=None):
        self._upgrading = True
        try:
            return super().starttls(ssl_context)
        finally:
            self._upgrading = False

    def _get_capabilities(self):
        if self._upgrading:
            if any(getattr(self, "_readbuf", ())):
                raise self.abort("Unexpected buffered plaintext at STARTTLS")
            self.untagged_responses.clear()
        return super()._get_capabilities()


def _wire_string(value: str) -> str:
    if not printable_ascii(value):
        raise DiagnosticError("Invalid ASCII IMAP string.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _unquote(value: bytes) -> bytes:
    if value.startswith(b'"'):
        return re.sub(rb'\\(["\\])', rb"\1", value[1:-1])
    return value


def _display(value: bytes) -> str:
    return value.decode("ascii", "backslashreplace")


def _number(value: bytes, limit: int, *, zero: bool = False) -> int:
    if not _NUMBER.fullmatch(value) or not int(not zero) <= int(value) <= limit:
        raise DiagnosticError("Invalid IMAP numeric response.")
    return int(value)


def _ok(reply, operation: str):
    status, data = reply
    if status != "OK":
        raise DiagnosticError(f"IMAP {operation} was not accepted.")
    return data


def _flags(value: bytes) -> frozenset[str]:
    if not (value.startswith(b"(") and value.endswith(b")")):
        raise DiagnosticError("Invalid IMAP flag list.")
    items = value[1:-1].split()
    if any(not _FLAG.fullmatch(item) or b"(" in item or b")" in item for item in items):
        raise DiagnosticError("Invalid IMAP flag list.")
    return frozenset(item.decode("ascii").lower() for item in items)


def _uid_arg(uid: int) -> str:
    if type(uid) is not int or not 1 <= uid <= MAX_UID:
        raise DiagnosticError("Invalid IMAP UID.")
    return str(uid)


@dataclass(frozen=True)
class Fetch:
    uid: int
    flags: frozenset[str] | None = None
    size: int | None = None
    modseq: int | None = None
    body: bytes | None = None


def fetch_records(data, *, body_limit: int = MAX_BYTES) -> Iterator[Fetch]:
    """Parse only the requested FETCH grammar, including UID after a body literal."""
    for parts in _fetch_parts(data):
        start = _FETCH_START.match(parts[0])
        if not start:
            raise DiagnosticError("Invalid IMAP FETCH response.")
        values = {}
        text = parts[0][start.end() :]
        tail = iter(parts[1:])
        while text != b")":
            attr = _ATTR.match(text)
            if not attr:
                raise DiagnosticError("Unexpected IMAP FETCH attribute.")
            name = attr[1].upper()
            if name in values:
                raise DiagnosticError("Duplicate IMAP FETCH attribute.")
            rest = text[attr.end() :]
            if name == b"BODY[]<0>" and (literal := _LITERAL.fullmatch(rest)):
                value = next(tail, None)
                text = next(tail, None)
                if value is None or text is None or len(value) != int(literal[1]):
                    raise DiagnosticError("Incomplete IMAP FETCH literal.")
                if len(value) > body_limit:
                    raise DiagnosticError("IMAP FETCH body exceeds the diagnostic limit.")
                body_limit -= len(value)
                values[name] = value
            else:
                expression = {
                    b"FLAGS": rb"\([^()]*\)",
                    b"MODSEQ": rb"\([0-9]+\)",
                    b"BODY[]<0>": _QUOTED + rb"|NIL",
                }.get(name, rb"[0-9]+")
                item = re.match(rb"(?:" + expression + rb")(?=[ )])", rest, re.I)
                if not item:
                    raise DiagnosticError("Invalid IMAP FETCH value.")
                value = item[0]
                text = rest[item.end() :]
                if name == b"FLAGS":
                    values[name] = _flags(value)
                elif name == b"MODSEQ":
                    values[name] = _number(value[1:-1], 2**64 - 1)
                elif name == b"BODY[]<0>":
                    if len(value) == 3 and value.upper() == b"NIL":
                        values[name] = None
                    else:
                        if len(value) > 2 * body_limit + 2:
                            raise DiagnosticError("IMAP FETCH body exceeds the diagnostic limit.")
                        decoded_size = (
                            len(value) - 2 - sum(1 for _ in re.finditer(rb'\\["\\]', value))
                        )
                        if decoded_size > body_limit:
                            raise DiagnosticError("IMAP FETCH body exceeds the diagnostic limit.")
                        body_limit -= decoded_size
                        values[name] = _unquote(value)
                else:
                    values[name] = _number(value, MAX_UID, zero=name != b"UID")
            text = text.removeprefix(b" ")
        if next(tail, None) is not None:
            raise DiagnosticError("Unexpected IMAP FETCH literal.")
        if b"UID" in values:
            yield Fetch(
                uid=values[b"UID"],
                flags=values.get(b"FLAGS"),
                size=values.get(b"RFC822.SIZE"),
                modseq=values.get(b"MODSEQ"),
                body=values.get(b"BODY[]<0>"),
            )


def _fetch_parts(data) -> Iterator[list[bytes]]:
    pending = []
    for item in data:
        if isinstance(item, tuple):
            pending.extend(item)
        elif isinstance(item, bytes):
            yield [*pending, item]
            pending.clear()
        elif item is not None:
            raise DiagnosticError("Unexpected IMAP FETCH response.")
    if pending:
        raise DiagnosticError("Missing IMAP FETCH literal trailer.")


@dataclass(frozen=True)
class Mailbox:
    uidvalidity: int
    permanentflags: frozenset[str]
    highestmodseq: int | None
    messages: int | None
    flags: frozenset[str] = frozenset()


class Session:
    def __init__(self, client: BoundedIMAP | BoundedStartTLS):
        self.client = client

    def capabilities(self) -> list[str]:
        data = _ok(self.client.capability(), "CAPABILITY")
        return sorted({_display(word).upper() for item in data if item for word in item.split()})

    def folders(self) -> list[dict]:
        self.client.literal_budget = MAX_BYTES * 2
        data = _ok(self.client.list('""', '"*"'), "LIST")
        folders = []
        for item in data:
            if item is None or item == b"":
                continue
            line = item[0] if isinstance(item, tuple) else item
            match = _LIST.fullmatch(line)
            if not match:
                raise DiagnosticError("Unsupported IMAP LIST response.")
            attr, sep, wire = match.groups()
            if isinstance(item, tuple):
                literal = _LITERAL.fullmatch(wire)
                if not literal or int(literal[1]) != len(item[1]):
                    raise DiagnosticError("Invalid IMAP LIST literal.")
                name = item[1]
            else:
                name = _unquote(wire)
            folders.append(
                {
                    "wire_name": _display(name),
                    "delimiter": None if sep.upper() == b"NIL" else _display(_unquote(sep)),
                    "attributes": sorted(_flags(b"(" + attr + b")")),
                }
            )
        return folders

    def select(self, mailbox: str, *, readonly: bool = True, condstore: bool = False) -> Mailbox:
        wire = _wire_string(mailbox)
        if condstore:
            data, highest = _select_condstore(self.client, wire, readonly)
        else:
            data = _ok(self.client.select(wire, readonly=readonly), "mailbox selection")
            highest = None
        _, uids = self.client.response("UIDVALIDITY")
        if not uids or uids[-1] is None:
            raise DiagnosticError("Server did not return UIDVALIDITY.")
        _, permanent = self.client.response("PERMANENTFLAGS")
        _, flags = self.client.response("FLAGS")
        return Mailbox(
            _number(uids[-1], MAX_UID),
            _flags(permanent[-1]) if permanent and permanent[-1] is not None else frozenset(),
            highest,
            _number(data[-1], MAX_UID, zero=True) if data and data[-1] is not None else None,
            _flags(flags[-1]) if flags and flags[-1] is not None else frozenset(),
        )

    def _fetch(self, uid: int, items: str, *, limit: int = MAX_BYTES) -> list[Fetch]:
        self.client.literal_limit = limit
        self.client.literal_budget = limit
        self.client.line_limit = min(_LINE_LIMIT, _FETCH_FRAMING + 2 * limit)
        try:
            self.client.response("FETCH")
            data = _ok(self.client.uid("FETCH", _uid_arg(uid), items), "UID FETCH")
            return [record for record in fetch_records(data, body_limit=limit) if record.uid == uid]
        finally:
            self.client.literal_limit = MAX_BYTES
            self.client.literal_budget = MAX_BYTES * 2
            self.client.line_limit = _LINE_LIMIT

    def fetch_flags(self, uid: int, *, condstore: bool = False) -> Fetch:
        records = self._fetch(uid, "(UID FLAGS MODSEQ)" if condstore else "(UID FLAGS)", limit=0)
        matching = [r for r in records if r.flags is not None and (not condstore or r.modseq)]
        if not matching:
            raise DiagnosticError("No matching UID flag information returned.")
        match = matching[-1]
        return match if condstore else Fetch(uid=match.uid, flags=match.flags)

    def fetch_message(self, uid: int, limit: int) -> tuple[Fetch, bytes | None]:
        if type(limit) is not int or not 1 <= limit <= MAX_BYTES:
            raise DiagnosticError("Invalid message fetch limit.")
        records = self._fetch(uid, "(UID RFC822.SIZE FLAGS)", limit=0)
        metadata = [r for r in records if r.size is not None and r.flags is not None]
        if len(metadata) != 1:
            raise DiagnosticError("Missing or ambiguous UID message metadata.")
        record = metadata[0]
        if record.size > limit:
            return record, None
        count = min(limit, record.size + 1)
        records = self._fetch(uid, f"(UID BODY.PEEK[]<0.{count}>)", limit=count)
        bodies = [r.body for r in records if r.body is not None]
        if len(bodies) != 1 or len(bodies[0]) != record.size:
            raise DiagnosticError("Message body does not match RFC822.SIZE; no identity computed.")
        return record, bodies[0]

    def create(self, mailbox: str) -> None:
        status, _ = self.client.create(_wire_string(mailbox))
        if status != "OK":
            raise DiagnosticError(
                "Could not create a top-level test mailbox. Check permissions and namespace; "
                "INBOX-prefix-only layouts are unsupported."
            )

    def append(self, mailbox: str, fixture: bytes) -> None:
        _ok(
            self.client.append(_wire_string(mailbox), rf"(\Flagged {FOREIGN_FLAG})", None, fixture),
            "fixture APPEND",
        )

    def fixture_uid(self, message_id: str) -> int:
        data = _ok(
            self.client.uid("SEARCH", None, "HEADER", "Message-ID", _wire_string(message_id)),
            "fixture UID SEARCH",
        )
        if len(data) != 1 or data[0] is None or len(data[0].split()) != 1:
            raise DiagnosticError("Expected exactly one UID matching the synthetic Message-ID.")
        return _number(data[0].strip(), MAX_UID)

    def store(
        self, uid: int, flags: tuple[str, ...], *, add: bool = True, unchanged: int | None = None
    ) -> str:
        """Only add/remove diagnostic workflow keywords."""
        target = _uid_arg(uid)
        if not flags or any(not diagnostic_keyword(flag) for flag in flags):
            raise DiagnosticError("Invalid diagnostic STORE flags.")
        op = "+FLAGS.SILENT" if add else "-FLAGS.SILENT"
        args = f"({' '.join(flags)})"
        if unchanged is not None:
            return _conditional_store(self.client, target, unchanged, op, args)
        status, _ = self.client.uid("STORE", target, op, args)
        return "applied" if status == "OK" else "rejected"

    def replace_flags(self, snapshot: Fetch, mailbox: Mailbox, *, add: str, drop: str) -> str:
        """Replace one workflow flag atomically without discarding unrelated flags."""
        if (
            snapshot.flags is None
            or snapshot.modseq is None
            or not diagnostic_keyword(add)
            or not diagnostic_keyword(drop)
        ):
            raise DiagnosticError("A valid workflow change and CONDSTORE snapshot are required.")
        mutable = {flag.lower() for flag in snapshot.flags} - {r"\recent"}
        permanent = {flag.lower() for flag in mailbox.permanentflags}
        if drop.lower() not in mutable or add.lower() in mutable:
            raise DiagnosticError("Requested replacement does not match the workflow snapshot.")
        transmitted = (mutable - {drop.lower()}) | {add}
        for flag in {*mutable, *transmitted}:
            if not flag.isascii() or not _STORE_FLAG.fullmatch(flag):
                raise DiagnosticError("Refusing replacement with an unsupported flag atom.")
            lower = flag.lower()
            if lower not in permanent and (lower.startswith("\\") or r"\*" not in permanent):
                raise DiagnosticError("Refusing replacement: snapshot has a non-permanent flag.")
        return _conditional_store(
            self.client,
            _uid_arg(snapshot.uid),
            snapshot.modseq,
            "FLAGS.SILENT",
            f"({' '.join(sorted(transmitted))})",
        )


def _select_condstore(
    client: BoundedIMAP | BoundedStartTLS, wire: str, readonly: bool
) -> tuple[list[bytes | None], int | None]:
    # imaplib.select() has no parameter for a SELECT/EXAMINE modifier. Match its state handling.
    client.untagged_responses = {}
    client.is_readonly = readonly
    status, data = client._simple_command("EXAMINE" if readonly else "SELECT", wire, "(CONDSTORE)")
    if status != "OK":
        client.state = "AUTH"
        raise DiagnosticError("IMAP CONDSTORE select was not accepted.")
    client.state = "SELECTED"
    if not readonly and (
        "READ-ONLY" in client.untagged_responses
        or any(line and line.upper().startswith(b"[READ-ONLY]") for line in data)
    ):
        raise DiagnosticError("Test mailbox is read-only.")
    # Inspect original status lines: imaplib returns [None] both for a missing
    # response code and for the explicit, argument-free [NOMODSEQ].
    responses = client.untagged_responses
    codes = [line for line in responses.get("OK", ()) if _SELECT_MODSEQ.match(line or b"")]
    other = [*data, *responses.get("NO", ()), *responses.get("BAD", ())]
    if len(codes) != 1 or any(_SELECT_MODSEQ.match(line or b"") for line in other):
        raise DiagnosticError(
            "CONDSTORE selection requires exactly one untagged OK HIGHESTMODSEQ or NOMODSEQ."
        )
    highest = None
    if not re.match(rb"\[NOMODSEQ\](?: |$)", codes[0], re.I):
        match = re.match(rb"\[HIGHESTMODSEQ ([0-9]{1,19})\](?: |$)", codes[0], re.I)
        if not match or not 1 <= int(match[1]) <= 2**63 - 1:
            raise DiagnosticError("Malformed HIGHESTMODSEQ or NOMODSEQ in CONDSTORE selection.")
        highest = int(match[1])
    return responses.get("EXISTS", [None]), highest


def _conditional_store(client: BoundedIMAP, uid: str, modseq: int, op: str, flags: str) -> str:
    # imaplib.uid('STORE', ...) has no argument for UNCHANGEDSINCE (notably on Python 3.14).
    if type(modseq) is not int or not 1 <= modseq <= 2**64 - 1:
        raise DiagnosticError("Invalid CONDSTORE modification sequence.")
    client.response("MODIFIED")
    status, data = client._simple_command(
        "UID", "STORE", uid, f"(UNCHANGEDSINCE {modseq})", op, flags
    )
    _, modified = client.response("MODIFIED")
    values = [value for value in modified if value is not None]
    # imaplib buffers response codes from untagged replies, not the tagged completion.
    for line in data:
        tagged = re.match(rb"\[MODIFIED ([^]]*)\](?: |$)", line or b"", re.I)
        if tagged:
            values.append(tagged[1])
    if values:
        # Only one UID was requested; accept that UID (including equivalent singleton sets).
        singleton = rb"(?:" + uid.encode("ascii") + rb")"
        if any(not re.fullmatch(singleton + rb"(?::" + singleton + rb")?", v) for v in values):
            raise DiagnosticError("Unexpected MODIFIED UID in CONDSTORE response.")
        return "modified"
    return "applied" if status == "OK" else "rejected"


@contextmanager
def connect(settings: Settings, password: str) -> Iterator[Session]:
    client = None
    broken = False
    verified = False
    stage = "TLS connection"
    try:
        context = ssl.create_default_context()
        if settings.tls == "implicit":
            client = BoundedIMAP(
                settings.host,
                settings.effective_port,
                ssl_context=context,
                timeout=settings.timeout,
            )
        elif settings.tls == "starttls":
            stage = "STARTTLS negotiation"
            client = BoundedStartTLS(
                settings.host, settings.effective_port, timeout=settings.timeout
            )
            if client.state != "NONAUTH":
                raise DiagnosticError("Refusing STARTTLS from an already authenticated greeting.")
            _ok(client.starttls(ssl_context=context), "STARTTLS")
        else:
            raise DiagnosticError("IMAP requires a verified TLS connection.")
        verified = True
        client.debug = 0
        stage = "authentication"
        if client.state != "NONAUTH":
            raise DiagnosticError("Expected a non-authenticated TLS IMAP connection.")
        _ok(client.login(_wire_string(settings.username), password), "authentication")
        stage = "session operation"
        yield Session(client)
    except (OSError, imaplib.IMAP4.abort):
        broken = True
        raise DiagnosticError(f"IMAP {stage} failed.") from None
    except (imaplib.IMAP4.error, ValueError):
        raise DiagnosticError(f"IMAP {stage} failed.") from None
    finally:
        if client is not None:
            # Never use CLOSE: it can expunge messages. LOGOUT does not expunge.
            if verified and not broken:
                with suppress(OSError, imaplib.IMAP4.error, ValueError):
                    client.logout()
            with suppress(OSError, AttributeError):
                client.shutdown()
