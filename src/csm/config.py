"""Connection settings; authentication secrets are never read from TOML."""

import tomllib
from dataclasses import dataclass
from pathlib import Path


class DiagnosticError(Exception):
    """A safe, user-facing diagnostic failure (never carries server response text)."""


def printable_ascii(value: object) -> bool:
    return isinstance(value, str) and bool(value) and all(32 <= ord(ch) <= 126 for ch in value)


@dataclass(frozen=True)
class Settings:
    host: str
    username: str
    port: int | None = None
    mailbox: str = "INBOX"
    timeout: int = 15
    tls: str = "implicit"

    @property
    def effective_port(self) -> int:
        return self.port if self.port is not None else (143 if self.tls == "starttls" else 993)


def load_settings(path: Path) -> Settings:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, ValueError):
        raise DiagnosticError("Cannot read configuration as TOML.") from None
    imap = data.get("imap")
    if set(data) != {"imap"} or not isinstance(imap, dict):
        raise DiagnosticError("Configuration must contain only an [imap] table.")
    if imap.keys() - Settings.__dataclass_fields__.keys():
        raise DiagnosticError("Unknown IMAP setting; do not put credentials in the TOML file.")
    if not all(printable_ascii(imap.get(key)) for key in ("host", "username")):
        raise DiagnosticError("IMAP host and username must be nonempty printable ASCII.")
    settings = Settings(**imap)
    if not printable_ascii(settings.mailbox):
        raise DiagnosticError("IMAP mailbox must be a nonempty ASCII wire name.")
    if settings.tls not in ("implicit", "starttls"):
        raise DiagnosticError('IMAP tls must be "implicit" or "starttls".')
    if settings.port is not None and (
        type(settings.port) is not int or not 1 <= settings.port <= 65535
    ):
        raise DiagnosticError("IMAP port must be an integer from 1 to 65535.")
    if type(settings.timeout) is not int or not 1 <= settings.timeout <= 120:
        raise DiagnosticError("IMAP timeout must be an integer from 1 to 120 seconds.")
    return settings
