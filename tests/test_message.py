import hashlib

import pytest

from csm.message import identity, mime_summary, ticket_id, workflow


@pytest.mark.parametrize(
    ("headers", "state"),
    [
        (b"Subject: hi", "missing"),
        (b"Message-ID: not an id", "malformed"),
        (b"Message-ID: <a@example.test>", "present"),
        (b"Message-ID: <a@example.test>\r\nMessage-ID: <a@example.test>", "multiple"),
        (b"Message-ID: <\xff@example.test>", "malformed"),
    ],
)
def test_hashes_exact_bytes_regardless_of_header_state(headers, state):
    raw = headers + b"\r\n\r\nA\xb6\r\n"
    assert identity(raw) == {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "message_id": state,
        "ticket_id": ticket_id(raw),
    }
    assert identity(raw[:-2] + b"\n")["sha256"] != identity(raw)["sha256"]


def test_reused_message_id_does_not_merge_different_bytes():
    raw = b"Message-ID: <a@example.test>\r\n\r\n"
    assert identity(raw + b"one") != identity(raw + b"two")


def test_workflow_does_not_guess_at_conflicts():
    identifier = ticket_id(b"test")
    assert len(identifier) == 30
    flags = [r"\Flagged", "CURA_STATUS_OPEN", "CURA_owner_abc", f"CURA_ID_{identifier}"]
    assert workflow(flags) == {
        "status": "open",
        "owner": "abc",
        "ticket_id": identifier,
    }
    assert workflow(["cura_status_new", "cura_owner_a", "cura_owner_b"]) == {
        "ticket_id": None,
        "status": None,
        "status_conflict": ["new"],
        "owner": None,
        "owner_conflict": ["a", "b"],
    }
    assert workflow([r"\Seen"]) == {"status": None, "owner": None, "ticket_id": None}


def test_ticket_id_has_known_encoding_and_is_based_on_original_bytes():
    assert ticket_id(b"") == "COS-4OYMIQUY7QOBJGX36TEJS35ZEQ"
    assert ticket_id(b"a\n") != ticket_id(b"a\r\n")


def test_multilingual_multipart_reports_types_but_not_payload_or_header_values():
    raw = (
        "Subject: 私有主题\r\n"
        "From: private@example.test\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=example\r\n\r\n"
        "--example\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        "Grüße, 東京 مرحبا!\r\n"
        "--example\r\nContent-Type: application/x-private-value\r\n"
        "Content-Disposition: attachment; filename=private.pdf\r\n\r\n"
        "private attachment\r\n--example--\r\n"
    ).encode()
    assert mime_summary(raw) == {
        "complete": True,
        "multipart": True,
        "parts": 3,
        "content_types": {"multipart/mixed": 1, "other": 1, "text/plain": 1},
        "defects": [],
    }


def test_malformed_mime_reports_only_defect_types():
    raw = b"Content-Type: multipart/mixed\r\n\r\nunframed private content"
    assert "NoBoundaryInMultipartDefect" in mime_summary(raw)["defects"]
    assert "private" not in repr(mime_summary(raw))


def test_mime_summary_bounds_parts_depth_and_parser_recursion():
    old = (
        b"Content-Type: multipart/mixed; boundary=x\r\n\r\n"
        + b"--x\r\n\r\nx\r\n" * 140
        + b"--x--\r\n"
    )
    assert mime_summary(old)["limit"] == "parts"
    nested = b"Content-Type: message/rfc822\r\n\r\n" * 30 + b"\r\nx\r\n"
    assert mime_summary(nested)["limit"] == "depth"
    assert identity(nested)["ticket_id"] == ticket_id(nested)


def test_parser_recursion_error_does_not_escape(monkeypatch):
    def too_deep(*_):
        raise RecursionError("private parser detail")

    monkeypatch.setattr("csm.message.BytesParser.parsebytes", too_deep)
    result = mime_summary(b"opaque")
    assert result["limit"] == "depth" and not result["complete"]
    assert "private" not in repr(result)
