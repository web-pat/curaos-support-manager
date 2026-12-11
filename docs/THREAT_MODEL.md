# Threat model

## Assets and boundaries

- The IMAP credentials authorize whatever the account permits. The tool has
  no mechanism to lower those rights. Use a disposable account with no real
  mail or connected automation and only the privileges needed for testing.
- TLS uses the platform's trusted roots and checks the configured hostname.
  An untrusted endpoint cannot be selected by disabling checks. A valid
  certificate does not guarantee trustworthy server behavior.
- Credentials are deliberately excluded from config, command arguments,
  environment input, diagnostic JSON, and wire logs. The CLI asks once on a
  controlling terminal, confirms echo is off, and cannot fall back to reading
  stdin. Credentials remain in session process memory while connections are
  needed; suitably privileged local processes may be able to read it.
- Even without message bodies, folders, flags, UIDs and content hashes can be
  sensitive; a hash can confirm that a known message is present. Review and
  redact diagnostic output before sharing it.

## Mistakes, conflicts, and non-goals

Normal reads use `EXAMINE` and `BODY.PEEK`; `sync-test` is an explicit opt-in
and cannot be aimed at a configured mailbox or caller-supplied UID. The tool
never deletes or expunges mail; it reports the candidate folder even after
an ambiguous CREATE. An operator must verify the exact folder and that its
contents are exclusively synthetic before manually removing it. Never delete
an unidentified folder. Do not run
other clients, mailbox rules, or external automation in the generated folder
during the probe.

Writable keywords are shared mutable metadata, not trusted claims or an
authorization layer. Anyone with sufficient mailbox access can spoof an owner
or status. CONDSTORE exposes stale writes, not malicious users or a lost
update spanning multiple commands. There is no application-level signing,
accidental-production-account detection, or reconciliation in this phase.

The tool treats fetched bytes as data, does not render HTML or execute
attachments, bounds FETCH lines and message bodies, and uses per-socket timeouts. This is
not a sandbox against a resource-exhausting IMAP server: LIST and unsolicited
responses are not paginated, and a per-operation socket timeout is not an
overall run deadline. Only use a trusted test service.
