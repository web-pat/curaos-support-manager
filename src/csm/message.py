"""Message identity and the prototype's flag conventions."""

import base64
import hashlib
import re
from collections.abc import Iterable
from email import policy
from email.errors import MessageError
from email.message import EmailMessage
from email.parser import BytesHeaderParser, BytesParser

STATUSES = ("open", "waiting")
ID_PREFIX = "cura_id_"
STATUS_PREFIX = "cura_status_"
OWNER_PREFIX = "cura_owner_"
WORKFLOW_PREFIXES = (ID_PREFIX, STATUS_PREFIX, OWNER_PREFIX)
_ID = re.compile(r"cos-[a-z2-7]{25}[aeimquy4]", re.ASCII)
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,31}", re.ASCII)
MIME_MAX_PARTS = 128
MIME_MAX_DEPTH = 12
_MIME_TYPES = frozenset(
    {
        "text/plain",
        "text/html",
        "text/calendar",
        "multipart/alternative",
        "multipart/mixed",
        "multipart/related",
        "multipart/digest",
        "multipart/signed",
        "multipart/encrypted",
        "message/rfc822",
        "message/delivery-status",
        "application/octet-stream",
        "application/pdf",
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
    }
)


def _ticket_id(digest: bytes) -> str:
    return "COS-" + base64.b32encode(digest[:16]).decode("ascii").rstrip("=")


def ticket_id(raw: bytes) -> str:
    return _ticket_id(hashlib.sha256(raw).digest())


def identity(raw: bytes) -> dict[str, str]:
    """Hash the unchanged IMAP octets, treating Message-ID as advisory only."""
    digest = hashlib.sha256(raw).digest()
    try:
        ids = BytesHeaderParser(policy=policy.compat32).parsebytes(raw).get_all("Message-ID", [])
        if not ids:
            state = "missing"
        elif len(ids) != 1:
            state = "multiple"
        else:
            # A deliberately conservative diagnostic, not RFC 5322 address validation.
            state = (
                "present"
                if re.fullmatch(r"<[^<>\s@]+@[^<>\s@]+>", str(ids[0]).strip(), re.ASCII)
                and str(ids[0]).isascii()
                else "malformed"
            )
    except (ValueError, TypeError):
        state = "malformed"
    return {"sha256": digest.hex(), "ticket_id": _ticket_id(digest), "message_id": state}


class _MIMEPartLimit(Exception):
    pass


def mime_summary(raw: bytes) -> dict:
    """Summarize already capped bytes without decoding or reporting any part payload."""
    created = 0

    def make_message(*, policy):
        nonlocal created
        created += 1
        if created > MIME_MAX_PARTS:
            raise _MIMEPartLimit
        return EmailMessage(policy=policy)

    result = {"complete": False, "multipart": None, "parts": 0, "content_types": {}, "defects": []}
    try:
        parsed = BytesParser(policy=policy.default.clone(message_factory=make_message)).parsebytes(
            raw
        )
        result["multipart"] = parsed.get_content_maintype() == "multipart"
        pending = [(parsed, 0)]
        defects = set()
        types = result["content_types"]
        while pending:
            part, depth = pending.pop()
            if depth > MIME_MAX_DEPTH:
                result["limit"] = "depth"
                continue
            kind = part.get_content_type()
            safe_kind = kind if kind in _MIME_TYPES else "other"
            types[safe_kind] = types.get(safe_kind, 0) + 1
            result["parts"] += 1
            defects.update(type(defect).__name__ for defect in part.defects)
            for name in ("Content-Type", "Content-Transfer-Encoding", "Content-Disposition"):
                defects.update(
                    type(defect).__name__ for defect in getattr(part.get(name), "defects", ())
                )
            pending.extend((child, depth + 1) for child in part.iter_parts())
        result["defects"] = sorted(defects)
        result["complete"] = "limit" not in result
    except _MIMEPartLimit:
        result["limit"] = "parts"
    except RecursionError:
        result["limit"] = "depth"
    except (MessageError, ValueError, TypeError, IndexError):
        result["error"] = "malformed-mime"
    return result


def workflow(flags: Iterable[str]) -> dict[str, str | list[str] | None]:
    normalized = {flag.lower() for flag in flags}
    out: dict[str, str | list[str] | None] = {}
    for field, prefix, valid in (
        ("ticket_id", ID_PREFIX, lambda value: _ID.fullmatch(value) is not None),
        ("status", STATUS_PREFIX, lambda value: value in STATUSES),
        ("owner", OWNER_PREFIX, lambda value: SLUG.fullmatch(value) is not None),
    ):
        values = sorted(flag[len(prefix) :] for flag in normalized if flag.startswith(prefix))
        value = values[0] if len(values) == 1 and valid(values[0]) else None
        out[field] = value.upper() if field == "ticket_id" and value else value
        if values and out[field] is None:
            out[f"{field}_conflict"] = values
    return out


def diagnostic_keyword(flag: str) -> bool:
    normalized = flag.lower()
    return (
        normalized.startswith(ID_PREFIX)
        and _ID.fullmatch(normalized[len(ID_PREFIX) :]) is not None
        or normalized.startswith(STATUS_PREFIX)
        and normalized[len(STATUS_PREFIX) :] in STATUSES
        or normalized.startswith(OWNER_PREFIX)
        and SLUG.fullmatch(normalized[len(OWNER_PREFIX) :]) is not None
    )
