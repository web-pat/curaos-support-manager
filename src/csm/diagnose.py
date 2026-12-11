"""Command-line entry point for the IMAP diagnostic prototype."""

import argparse
import json
import os
import sys
from pathlib import Path

from .config import DiagnosticError, load_settings, printable_ascii
from .imap import DEFAULT_MAX_BYTES, MAX_BYTES, MAX_UID, connect
from .message import identity, mime_summary, workflow
from .probe import DEFAULT_KEYWORDS, MAX_KEYWORDS, sync_test


def _bounded_int(maximum: int):
    def convert(raw: str) -> int:
        try:
            value = int(raw)
        except ValueError:
            value = 0
        if not 1 <= value <= maximum:
            raise argparse.ArgumentTypeError(f"expected an integer between 1 and {maximum}")
        return value

    return convert


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("csm.toml"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("capabilities", help="show authenticated server capabilities")
    commands.add_parser("folders", help="list folders and their ASCII IMAP wire names")
    fetch = commands.add_parser("fetch", help="inspect and hash one complete message by UID")
    fetch.add_argument("--uid", type=_bounded_int(MAX_UID), required=True)
    fetch.add_argument(
        "--max-bytes",
        type=_bounded_int(MAX_BYTES),
        default=DEFAULT_MAX_BYTES,
        help=f"body limit in bytes (default {DEFAULT_MAX_BYTES}, maximum {MAX_BYTES})",
    )
    keywords = commands.add_parser("keywords", help="inspect flags without writing")
    keywords.add_argument("--uid", type=_bounded_int(MAX_UID))
    for command in (fetch, keywords):
        command.add_argument("--mailbox", help="override the configured ASCII IMAP wire name")
    sync = commands.add_parser("sync-test", help="test writes in a newly created disposable folder")
    sync.add_argument(
        "--allow-write",
        action="store_true",
        required=True,
        help="allow CREATE, APPEND and keyword STORE; leave the test folder for manual cleanup",
    )
    sync.add_argument(
        "--keywords",
        type=_bounded_int(MAX_KEYWORDS),
        default=DEFAULT_KEYWORDS,
        help=f"additional ID keywords to try (default {DEFAULT_KEYWORDS}, max {MAX_KEYWORDS})",
    )
    return parser


def _password() -> str:
    try:
        import termios
    except ImportError:
        raise DiagnosticError("A POSIX terminal is required for the password prompt.") from None

    def open_tty(path, _):
        return os.open(path, os.O_RDWR | os.O_NOCTTY)

    try:
        with open("/dev/tty", "rb", buffering=0, opener=open_tty) as terminal:
            fd = terminal.fileno()
            old = termios.tcgetattr(fd)
            new = old.copy()
            echo = termios.ECHO | termios.ECHONL
            new[3] &= ~echo
            try:
                termios.tcsetattr(fd, termios.TCSAFLUSH, new)
                if termios.tcgetattr(fd)[3] & echo:
                    raise DiagnosticError("The password terminal did not disable echo.")
                os.write(fd, b"IMAP password: ")
                line = terminal.readline(4097)
            finally:
                termios.tcsetattr(fd, termios.TCSAFLUSH, old)
                os.write(fd, b"\n")
        if not line.endswith(b"\n"):
            raise DiagnosticError("No complete password read from the secure terminal.")
        password = line[:-1].decode("ascii")
    except (OSError, UnicodeError, termios.error):
        raise DiagnosticError(
            "Unable to read a password from a secure non-echo terminal."
        ) from None
    if not printable_ascii(password):
        raise DiagnosticError("IMAP password must be nonempty printable ASCII.")
    return password


def _flags_report(record) -> dict:
    flags = record.flags or frozenset()
    return {"uid": record.uid, "flags": sorted(flags), "workflow": workflow(flags)}


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        settings = load_settings(args.config)
        mailbox = getattr(args, "mailbox", None)
        if mailbox is None:
            mailbox = settings.mailbox
        if not printable_ascii(mailbox):
            raise DiagnosticError("IMAP mailbox must be a nonempty ASCII wire name.")
        password = _password()
        if args.command == "sync-test":
            report = sync_test(
                lambda: connect(settings, password), args.keywords, confirmed=args.allow_write
            )
            status = {"passed": 0, "interrupted": 130}.get(report["result"], 1)
        else:
            status = 0
            with connect(settings, password) as session:
                report = _inspect(args, session, mailbox)
        print(json.dumps(report, indent=2, sort_keys=True))
        return status
    except DiagnosticError as error:
        print(f"csm-diagnose: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("csm-diagnose: interrupted.", file=sys.stderr)
        return 130


def _inspect(args, session, mailbox: str) -> dict:
    if args.command == "capabilities":
        return {"capabilities": session.capabilities()}
    if args.command == "folders":
        return {"folders": session.folders()}
    selected = session.select(mailbox)
    report = {"mailbox": mailbox, "uidvalidity": selected.uidvalidity}
    if args.command == "keywords":
        report.update(
            flags_advertised=sorted(selected.flags),
            permanentflags_readonly=sorted(selected.permanentflags),
        )
        if args.uid is not None:
            report.update(_flags_report(session.fetch_flags(args.uid)))
    else:
        record, raw = session.fetch_message(args.uid, args.max_bytes)
        report.update(
            _flags_report(record),
            size=record.size,
            identity=identity(raw) if raw is not None else None,
            mime=mime_summary(raw) if raw is not None else None,
            body="hashed" if raw is not None else "skipped-over-size-limit",
        )
    return report


if __name__ == "__main__":
    raise SystemExit(main())
