# Plesk test guide

This is a manual acceptance guide. No live Plesk or Dovecot server is required
for development, and no server-specific result is implied by the unit tests.

1. In a Plesk **test** subscription, provision a dedicated empty mailbox. Do
   not use a production domain, support address, alias or mailbox with active
   client rules. Record the Plesk version, IMAP server/backend and relevant
   mailbox policy if the administrator can confirm them. Plesk alone does
   not identify the IMAP server or its storage format.
2. Obtain the IMAP hostname from the provider. It must match the TLS
   certificate and resolve from the client. Copy `config.example.toml` to
   `csm.toml`, fill in host and full login name, and choose implicit TLS
   (usually 993) or mandatory STARTTLS (usually 143) according to the test
   server. Omit `port` to use the mode's default. Leave credentials out of
   the config and output capture. If
   certificate verification fails, fix the hostname, certificate or trust
   chain rather than disabling verification.
3. Use a trusted test mail client or webmail to send the dedicated mailbox
   a small synthetic message with a unique test subject. Use only synthetic
   sender and recipient accounts and dummy text. Leave it unopened; disable
   any preview or automatic marking as read. Get its IMAP UID from a trusted
   test client's IMAP properties/log, or use an authenticated read-only IMAP
   session (`EXAMINE INBOX`, then `UID SEARCH HEADER Subject "unique test subject"`).
   Confirm there is exactly one match. A UID is not a sequence number; verify
   the folder and UIDVALIDITY match. Keep credentials and debug transcripts
   out of shared output.
4. Run `csm-diagnose capabilities` and `csm-diagnose folders`. Check the
   results for the test account and record CONDSTORE availability. Substitute
   the synthetic message's UID for `42` in the following commands:

   ```sh
   csm-diagnose keywords --mailbox INBOX --uid 42
   csm-diagnose fetch --mailbox INBOX --uid 42
   csm-diagnose keywords --mailbox INBOX --uid 42
   csm-diagnose fetch --mailbox INBOX --uid 42 --max-bytes 1
   csm-diagnose keywords --mailbox INBOX --uid 42
   ```

   Compare the three flag sets and UIDVALIDITY; `\Seen` should remain absent,
   and other flags should be unchanged apart from server-managed `\Recent`.
   The ordinary fetch should return a deterministic ID and MIME summary; the
   oversized fetch should report `skipped-over-size-limit` and `null` identity
   and MIME, without changing flags.
5. Run `csm-diagnose sync-test --allow-write --keywords 32`. Record
   `flag_sync`, `transition`, `condstore`, `additional_keywords`, and
   its reconnect result separately. Expect `cleanup: retained-for-manual-cleanup`.
   A limited number of verified additional ID keywords is an observation; it
   is not proof of a backend-wide limit. If top-level creation is denied and
   the server requires an `INBOX` prefix, the write probe does not support
   that layout.
6. Check `folders` again, including after a failure or unconfirmed CREATE.
   The probe never deletes or expunges anything. If the reported exact
   `CSM-Diagnose-*` folder exists, verify it belongs to your run and contains
   only synthetic diagnostic fixtures (or is empty), then manually remove it
   using a trusted mail client or administrative tool. If attribution or
   contents are unclear, leave it in place. Do not bulk-delete by prefix.
7. Record command exit statuses and redact identifying data before sharing
   the report. Record maintenance/restore durability as **unverified**; this
   test does not delete indexes, trigger maintenance, or restore backups.

Do not run invasive maintenance experiments on any shared mailbox. Any
future restore validation needs an explicitly approved disposable environment
and its own procedure.
