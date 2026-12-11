# curaos-support-manager

A client-side, mail-gated support manager prototype. Phase 0/1 is an **IMAP diagnostic
CLI**, not a ticket UI or mail sender. It checks whether an IMAP account can support
shared status and ownership by means of keywords.

## Install

Requires Python 3.11 or newer. The CLI has no third-party runtime dependencies.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
cp config.example.toml csm.toml
```

Edit `csm.toml` to point to a dedicated test account; the example host is a
placeholder. Use the server's certificate hostname. Set `tls = "implicit"`
for implicit TLS (default port 993) or `tls = "starttls"` for mandatory STARTTLS
(default port 143). Adjust or omit `port` when changing modes. The CLI verifies
the certificate and will not authenticate if TLS fails. It prompts once without
echo on a POSIX controlling terminal, including for commands that use several IMAP
connections. Passwords from config, command arguments, environment variables,
and redirected input are not supported. IMAP LOGIN uses printable ASCII credentials.

## Run diagnostics

```sh
csm-diagnose --config csm.toml capabilities
csm-diagnose --config csm.toml folders
csm-diagnose --config csm.toml keywords --mailbox INBOX --uid 42
csm-diagnose --config csm.toml fetch --mailbox INBOX --uid 42 --max-bytes 65536
```

`--config` defaults to `csm.toml`; omit `--mailbox` to use the configured folder.
Substitute an existing IMAP UID (not a sequence number). The result identifies the
folder's current UIDVALIDITY. `keywords` without a UID shows mailbox flag
advertisements. `fetch` does not print the body or header values. For a complete,
bounded `BODY.PEEK` response it derives a SHA-256 hash and deterministic `COS-…`
ticket ID and reports a limited MIME summary (content-type counts and defect
classes). It does not decode or open attachments. Oversized messages return
metadata only.

The only write diagnostic requires explicit permission:

```sh
csm-diagnose --config csm.toml sync-test --allow-write --keywords 32
```

**Use a dedicated non-production account.** This creates a randomly named
`CSM-Diagnose-*` folder, adds synthetic messages, and tests workflow keywords
with two sessions and a reconnect. It does not write to the configured mailbox
or delete or expunge anything. The JSON report names the folder for **manual,
verified cleanup**. A `passed` result does not imply CONDSTORE support or that
all requested keywords fit; inspect `transition`, `condstore`, and
`additional_keywords` (including its reconnect result) separately. The test
measures only what it observes within the configured bound on that account.

## Develop

```sh
python -m pip install -e '.[dev]'
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

Tests simulate IMAP behavior; they do not contact a mail server.
See the [Plesk test guide](docs/PLESK_TEST_GUIDE.md), [architecture](docs/ARCHITECTURE.md),
[IMAP protocol notes](docs/IMAP_PROTOCOL.md), [threat model](docs/THREAT_MODEL.md),
[roadmap](docs/ROADMAP.md), [contributing guide](CONTRIBUTING.md), and
[security policy](SECURITY.md).

License: [GNU General Public License, version 3](LICENSE).
