"""Example 2: Hot-backup a live SQLite database alongside source files, verify, and restore."""

from __future__ import annotations

import pathlib
import sqlite3
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from srcvault import create_backup, restore_archive, verify_archive

with tempfile.TemporaryDirectory() as tmp:
    proj = pathlib.Path(tmp) / "sqlite_app"
    proj.mkdir()
    (proj / "app.py").write_text("print('hello srcvault')\n", encoding="utf-8")

    db_file = proj / "data.sqlite3"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO notes (body) VALUES ('backed up cleanly')")
    conn.commit()
    conn.close()

    archive = pathlib.Path(tmp) / "sqlite_app.zip"
    backup = create_backup(proj, archive, include_sqlite=True)
    print("Included DB dumps:", backup.databases_included)

    check = verify_archive(archive)
    assert check.valid and check.checked_databases == 1

    restored = pathlib.Path(tmp) / "restored"
    restore_archive(archive, restored)
    restored_db = restored / "_databases" / "data.sqlite3"
    rconn = sqlite3.connect(restored_db)
    print("Restored row:", rconn.execute("SELECT body FROM notes").fetchone())
    rconn.close()
