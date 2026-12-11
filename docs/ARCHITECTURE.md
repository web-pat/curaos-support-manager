# Architecture

The intended application manages support by email without introducing a separate
ticket server. Clients would share an IMAP mailbox; shared message flags would
represent workflow state. IMAP access and mailbox administration still require
an existing mail service. This prototype neither manages the service nor grants
access to it.

## Phase 0/1

| Module | Responsibility |
| --- | --- |
| `csm.config` | Validate a local TOML configuration; do not load credentials from it. |
| `csm.diagnose` | Prompt securely or read a session secret from the environment, run a command, print JSON. |
| `csm.imap` | Verified implicit TLS and mandatory STARTTLS, bounded responses, and isolated CONDSTORE helpers. |
| `csm.message` | Byte identity, bounded MIME summary, and case-insensitive workflow keyword interpretation. |
| `csm.probe` | Coordinate two independent authenticated sessions and a reconnect in a disposable folder. |

No persisted client state, server hooks, external database, Qt dependency,
background synchronizer, or SMTP sending is implemented.

## Identity and shared state

The full content digest is SHA-256 of the entire original message as
returned by IMAP, including exact header and body octets and line endings.
The deterministic ticket ID is `COS-` followed by unpadded uppercase Base32
of the first 16 digest bytes (128 bits). Neither identifier hashes parsed or
reserialized mail. Neither depends on
mailbox, flags, sequence number, UID, UIDVALIDITY or Message-ID. Missing,
malformed and multiple Message-ID headers are diagnostic states, not lookup
failures. Two different messages may reuse a Message-ID; identical bytes
intentionally produce identical IDs, so distinguish physical copies with
account/folder/UIDVALIDITY/UID when necessary. Servers or transports that
rewrite the bytes can change the hash. An oversized or incomplete message has
no identity in this prototype. The MIME summary uses the same bounded input
and reports counts of allowlisted content types and defect classes, not
custom MIME tokens, header values, bodies or attachment data. Part count and
summary depth are bounded; MIME limits do not change byte-derived identity.

Shared workflow uses `cura_id_COS-…`, `cura_status_open`, `cura_status_waiting`
and `cura_owner_<slug>` keywords. The owner slug is a stable non-secret string
of 1–32 ASCII lowercase letters, digits or hyphens, beginning with a letter
or digit. It is not proof of a user's identity. IMAP flags are matched
case-insensitively. Missing values are unset; unknown or multiple values are
reported as conflicts and not silently resolved.

With CONDSTORE, the status transition is a single conditional full
`FLAGS.SILENT` replacement from a fresh snapshot. It preserves unrelated
mutable flags, excludes server-managed `\Recent`, and refuses replacement if
an unrelated flag cannot be safely written back. Without CONDSTORE, the probe
uses two best-effort `-FLAGS.SILENT` / `+FLAGS.SILENT` operations. Readers may
see no status in between, and concurrent edits or a failure can leave an
incomplete or conflicting state. This prototype does not enforce exclusive
claims or implement automatic conflict repair.
