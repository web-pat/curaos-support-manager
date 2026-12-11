# IMAP protocol notes

## Read-only diagnostics

- Use verified implicit TLS or mandatory STARTTLS. STARTTLS must succeed with
  certificate and hostname verification before LOGIN; the CLI does not fall
  back from either mode to unencrypted authentication. Use checked ASCII,
  quoted strings with imaplib.
- Use authenticated `CAPABILITY` and `LIST "" "*"`. LIST results show wire
  mailbox names (modified UTF-7 where applicable), not Unicode display names.
- Use `EXAMINE`, not writable `SELECT`, for `fetch` and `keywords`. A read-only
  `PERMANENTFLAGS` result may be empty even on a writable account.
- Bind a single requested UID in the selected folder; include the returned
  UIDVALIDITY in the output. First request `UID RFC822.SIZE FLAGS`; only then
  request `BODY.PEEK[]<0.n>` within the configured limit. An incorrect
  UID, partial origin, inconsistent size or truncated literal cannot
  produce an identity. Limits default to 64 KiB with a 1 MiB maximum.
  FETCH response lines and literals are capped, including framing and a budget
  for quoted-string escaping. Oversized quoted bodies are rejected before
  unescaping. Very large legal quoted replies may also exceed the protocol
  line cap; the client fails closed rather than retrying unbounded.
- Use `LOGOUT` rather than `CLOSE`, which can expunge messages marked deleted.

## Write probe

`sync-test` creates a fresh top-level `CSM-Diagnose-<random token>` mailbox.
Servers or accounts that require an `INBOX` prefix for newly created folders
are not supported by this write diagnostic; read-only commands can still
select configured wire names. The probe verifies the new mailbox is empty,
appends a synthetic fixture with `\Flagged` and a foreign keyword, and verifies
the exact fixture bytes and UID. Two authenticated sessions then check the
shared `cura_id_COS-…`, `cura_status_open` and `cura_owner_…` keywords and
verify that the entire unrelated flag baseline survives and the fixture
remains unseen (`\Recent` is excluded from comparisons).

When advertised, CONDSTORE is requested in `SELECT (CONDSTORE)`. If the mailbox
supports it, both sessions read the same initial message MODSEQ. The first
changes `open` to `waiting` in one `UID STORE ... (UNCHANGEDSINCE ...)
FLAGS.SILENT` replacement preserving the rest of the snapshot's mutable
flags. The second attempts a stale full replacement that would undo that
status transition; a stale delta on an unrelated flag is not an adequate
conflict test. A successful check requires an explicit `MODIFIED` response
identifying the fixture UID and no observed change by the stale write. The
client refuses full replacement if a snapshot flag cannot be safely restored.
A successful CONDSTORE selection must return exactly one valid untagged OK
`HIGHESTMODSEQ` or `NOMODSEQ`. A missing, malformed, duplicate or contradictory
response fails the probe rather than letting it write with best-effort deltas.
An explicit `NOMODSEQ` and lack of CONDSTORE advertisement are reported
separately; only these cases use best-effort, non-atomic deltas. Rejecting the
extension command or failing the conflict check also fails the probe. No
QRESYNC or IDLE is used.

The capacity sample tries up to 48 **additional** distinct `cura_id_COS-…`
keywords, one per synthetic reference in the same mailbox. This avoids
confounding folder keyword limits with many flags on a single message; the
total at maximum is 49 small messages including the workflow fixture. It
stops at the requested bound, a rejected STORE, or a keyword not retained.
Every counted ID must be seen by both sessions. Reconnect separately repeats
the UIDVALIDITY, UID, and flag checks for all sampled references and reports
how many IDs it verified. None of these observations proves a global capacity.
The diagnostic never sends `DELETE`, `EXPUNGE` or `MOVE`. Use the reported
mailbox name to perform [manual cleanup](PLESK_TEST_GUIDE.md) after checking
its contents.

### Dovecot Maildir

[Dovecot 2.3 Maildir documentation: IMAP keywords](https://doc.dovecot.org/2.3/admin_manual/mailbox_formats/maildir/#imap-keywords)
describes `a`–`z` filename flags and their mapping in `dovecot-keywords`.
Only 26 keyword slots can be represented in filenames; additional keywords
can be stored in Dovecot index files. This is **not** a hard server cap.
Successful ordinary reconnect says nothing about index rebuild/loss, a
mailbox move, or a backup/restore preserving the indexes and mapping.
Maintenance and restore durability remain **unverified**. Other backends,
Dovecot versions, quotas and account policies can behave differently.
