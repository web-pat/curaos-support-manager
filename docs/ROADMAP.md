# Roadmap

| Phase | Status | Scope |
| --- | --- | --- |
| 0 — foundation | Implemented | Python package, example config, documentation, simulated tests and linting. |
| 1 — IMAP feasibility | Prototype implemented; live acceptance pending | Read-only diagnostics, bounded byte identity and MIME summary, opt-in keyword synchronization, CONDSTORE and reconnect probes. Follow the [Plesk test guide](PLESK_TEST_GUIDE.md) for live acceptance. |
| Later — design gates | Not started | Confirm target backends and policies; validate backup/restore assumptions in a disposable environment; choose conflict/reconciliation rules and ticket grouping before adding persistent state. |
| Later — application | Out of current scope | Evaluate desktop/Qt UI, a recoverable cache and background synchronization, and SMTP reply workflows after the feasibility gates. |

Do not promote this prototype to a production ticket manager on the strength
of an ordinary reconnect test. A later design must also address duplicate
physical messages, reset UIDVALIDITY, privacy, and concurrent editing.
