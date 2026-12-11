Installation und Start
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
cp config.example.toml csm.toml

# csm.toml auf ein separates Testpostfach einstellen; kein Passwort eintragen.
csm-diagnose capabilities
csm-diagnose folders
csm-diagnose keywords --mailbox INBOX --uid 42
csm-diagnose fetch --mailbox INBOX --uid 42

# Ausschließlich mit einem dedizierten Nicht-Produktivkonto:
csm-diagnose sync-test --allow-write --keywords 32
42 durch die UID einer synthetischen Testnachricht ersetzen. Das Passwort wird verdeckt am Terminal abgefragt. Die Plesk-Testanleitung beschreibt, wie die UID ermittelt, \Seen vor und nach dem Abruf geprüft und der gemeldete Testordner kontrolliert manuell entfernt wird.
Verifikation und nächster Schritt
76 Offline-Tests bestanden unter Python 3.14.8. Ruff-Linting, Formatprüfung, CLI-Hilfe und Git-Diff-Prüfungen waren erfolgreich. Python 3.11 wurde nicht separat ausgeführt. Es wurde kein Mailserver kontaktiert.
Als Nächstes folgt der Test am separaten Zielpostfach, noch vor Cache, SMTP und GUI. Entscheidend ist nicht nur, ob Keywords nach einer Neuanmeldung sichtbar bleiben: Bei Dovecot Maildir können zusätzliche Keywords in Indexdateien liegen. Ein erfolgreicher Neuanmeldetest belegt daher nicht, dass die Ticketdaten auch nach Indexverlust oder einer Backup-Wiederherstellung erhalten bleiben.
