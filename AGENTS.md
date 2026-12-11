# Project instructions

- Write code, documentation, and tests in English. Use Python 3.11+ and prefer
  the standard library. Justify new runtime dependencies before adding them.
- Treat the existing shared IMAP mailbox as the source of truth for mail and
  shared workflow state. A future local cache must be disposable, rebuildable
  from IMAP, and never the only durable copy of shared data.
- Protect mail and credentials: verify TLS, minimize what is fetched and
  reported, and keep passwords, real messages, and sensitive diagnostics out of
  the repository, command-line arguments, logs, and test fixtures. Prefer
  read-only IMAP operations; preserve unrelated flags when writes are needed.
- Never develop or test against production services or with production
  credentials. Live tests require explicit operator opt-in, a dedicated
  non-production account, and synthetic data. Write diagnostics must stay
  isolated in disposable mailboxes.
- Keep routine checks offline with simulated IMAP responses. Run
  `python -m pytest`, `python -m ruff check .`, and
  `python -m ruff format --check .`. Report what was not verified rather than
  treating offline checks as evidence of live-server behavior.
- Follow [the roadmap](docs/ROADMAP.md). Phase 0/1 is an IMAP feasibility
  prototype; persistent synchronization, a desktop UI, and SMTP sending
  are out of scope unless explicitly approved.
