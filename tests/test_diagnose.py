import json
import termios
from contextlib import contextmanager
from unittest.mock import Mock

import pytest

from csm.config import DiagnosticError, load_settings
from csm.diagnose import main
from csm.imap import Fetch, Mailbox


@pytest.fixture
def config(tmp_path):
    file = tmp_path / "csm.toml"
    file.write_text('[imap]\nhost = "mail.example.test"\nusername = "user"\n', encoding="utf-8")
    return file


def test_config_does_not_accept_credentials(config):
    with config.open("a", encoding="utf-8") as file:
        file.write('password = "secret"\n')
    with pytest.raises(DiagnosticError, match="Unknown IMAP setting"):
        load_settings(config)


@pytest.mark.parametrize(
    ("extra", "expected"), [("", 993), ('tls = "starttls"\n', 143), ('tls = "plain"\n', None)]
)
def test_config_accepts_only_verified_tls_modes(config, extra, expected):
    with config.open("a", encoding="utf-8") as file:
        file.write(extra)
    if expected is None:
        with pytest.raises(DiagnosticError, match="IMAP tls"):
            load_settings(config)
    else:
        assert load_settings(config).effective_port == expected


@pytest.mark.parametrize(
    "args",
    [
        ["sync-test"],
        ["sync-test", "--allow-write", "--keywords", "49"],
        ["fetch", "--uid", "0"],
        ["fetch", "--uid", "1", "--max-bytes", "1048577"],
    ],
)
def test_unsafe_cli_usage_fails_before_network(args, monkeypatch):
    mock = Mock()
    monkeypatch.setattr("csm.diagnose.connect", mock)
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2
    mock.assert_not_called()


def test_fetch_output_does_not_leak_body_headers_or_credentials(config, monkeypatch, capsys):
    session = Mock()
    session.select.return_value = Mailbox(543, frozenset(), None, 1)
    raw = b"Message-ID: <private@example.test>\r\n\r\nPrivate text"
    session.fetch_message.return_value = Fetch(42, frozenset(), len(raw)), raw

    @contextmanager
    def connect(settings, password):
        assert settings.username == "user" and password == "Private Password"
        yield session

    monkeypatch.setattr("csm.diagnose.connect", connect)
    monkeypatch.setattr("csm.diagnose._password", lambda: "Private Password")
    assert main(["--config", str(config), "fetch", "--uid", "42"]) == 0
    captured = capsys.readouterr()
    assert "Private" not in captured.out and "private@example.test" not in captured.out
    data = json.loads(captured.out)
    assert data["uidvalidity"] == 543 and data["identity"]["message_id"] == "present"
    assert data["mime"]["content_types"] == {"text/plain": 1}
    session.select.assert_called_once_with("INBOX")


def test_missing_terminal_fails_even_with_environment_password(config, monkeypatch, capsys):
    mock = Mock()
    monkeypatch.setenv("CSM_IMAP_PASSWORD", "private")
    monkeypatch.setattr("csm.diagnose.open", Mock(side_effect=OSError), raising=False)
    monkeypatch.setattr("csm.diagnose.connect", mock)
    assert main(["--config", str(config), "capabilities"]) == 1
    assert "secure non-echo terminal" in capsys.readouterr().err
    mock.assert_not_called()


@pytest.mark.parametrize("disable_echo", [True, False])
def test_prompt_only_reads_after_echo_is_disabled(monkeypatch, disable_echo):
    from csm.diagnose import _password

    original = [0, 0, 0, termios.ECHO | termios.ECHONL]
    changed = original.copy()
    if disable_echo:
        changed[3] = 0
    tty = Mock()
    tty.fileno.return_value = 17
    tty.readline.return_value = b"secret\n"

    @contextmanager
    def open_tty(*args, **kwargs):
        assert args[0] == "/dev/tty"
        yield tty

    monkeypatch.setattr("csm.diagnose.open", open_tty, raising=False)
    monkeypatch.setattr(termios, "tcgetattr", Mock(side_effect=[original, changed]))
    set_attributes = Mock()
    monkeypatch.setattr(termios, "tcsetattr", set_attributes)
    monkeypatch.setattr("csm.diagnose.os.write", Mock())
    if disable_echo:
        assert _password() == "secret"
        tty.readline.assert_called_once_with(4097)
    else:
        with pytest.raises(DiagnosticError, match="did not disable echo"):
            _password()
        tty.readline.assert_not_called()
    assert set_attributes.call_args_list[0].args[2][3] == 0
    assert set_attributes.call_args_list[-1].args[2] == original


def test_oversized_fetch_returns_neither_identity_nor_mime(config, monkeypatch, capsys):
    session = Mock()
    session.select.return_value = Mailbox(543, frozenset(), None, 1)
    session.fetch_message.return_value = Fetch(42, frozenset(), 50), None

    @contextmanager
    def connect(*_):
        yield session

    monkeypatch.setattr("csm.diagnose.connect", connect)
    monkeypatch.setattr("csm.diagnose._password", lambda: "secret")
    assert main(["--config", str(config), "fetch", "--uid", "42", "--max-bytes", "10"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["body"] == "skipped-over-size-limit"
    assert data["identity"] is data["mime"] is None
