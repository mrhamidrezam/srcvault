"""Offline deterministic tests for database URI parsing, SQLite hot-backup, and mocked CLI adapters."""

from __future__ import annotations

import pathlib
import sqlite3
import subprocess

import pytest

from srcvault import DatabaseBackupError, backup_sqlite, dump_database, parse_db_uri


def test_parse_supported_db_uris() -> None:
    pg = parse_db_uri("postgresql://alice:s3cr3t@localhost:5433/appdb")
    assert pg.engine == "postgresql"
    assert pg.username == "alice"
    assert pg.password == "s3cr3t"
    assert pg.port == 5433
    assert pg.database == "appdb"

    my = parse_db_uri("mysql://root:pw@127.0.0.1:3306/shop")
    assert my.engine == "mysql"
    assert my.database == "shop"

    mg = parse_db_uri("mongodb+srv://user:pw@cluster.local/events")
    assert mg.engine == "mongodb"
    assert mg.database == "events"

    sq = parse_db_uri("sqlite:///data/main.sqlite3")
    assert sq.engine == "sqlite"
    assert sq.name == "main.sqlite3"

    with pytest.raises(DatabaseBackupError):
        parse_db_uri("oracle://user:pw@host/db")


def test_sqlite_hot_backup_wal_mode(tmp_path: pathlib.Path) -> None:
    src = tmp_path / "live.sqlite3"
    dst = tmp_path / "backup.sqlite3"

    conn = sqlite3.connect(src)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO users (name) VALUES ('hamidreza')")
    conn.commit()
    # Keep connection open while performing online hot-backup
    backup_sqlite(src, dst)
    conn.close()

    verify_conn = sqlite3.connect(dst)
    assert verify_conn.execute("SELECT name FROM users").fetchall() == [("hamidreza",)]
    verify_conn.close()


def test_postgres_and_mysql_pass_secrets_via_env_not_argv(tmp_path: pathlib.Path) -> None:
    calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_runner(cmd: list[str], *, env: dict[str, str], stdout: object = None, **_: object) -> subprocess.CompletedProcess[bytes]:
        calls.append((cmd, env))
        if hasattr(stdout, "write"):
            stdout.write(b"-- mock sql dump\n")  # type: ignore[union-attr]
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    pg_spec = parse_db_uri("postgresql://u:top_secret_pg@db/core")
    pg_res = dump_database(pg_spec, tmp_path / "pg", runner=fake_runner, which=lambda _: "pg_dump")
    assert pg_res.engine == "postgresql"
    assert pg_res.size_bytes > 0
    assert "top_secret_pg" not in " ".join(calls[0][0])
    assert calls[0][1]["PGPASSWORD"] == "top_secret_pg"

    my_spec = parse_db_uri("mysql://u:top_secret_my@db/shop")
    my_res = dump_database(my_spec, tmp_path / "my", runner=fake_runner, which=lambda n: "mysqldump" if n == "mysqldump" else None)
    assert my_res.engine == "mysql"
    assert "top_secret_my" not in " ".join(calls[1][0])
    assert calls[1][1]["MYSQL_PWD"] == "top_secret_my"


def test_missing_dump_binary_raises_clean_error(tmp_path: pathlib.Path) -> None:
    def missing_runner(*_: object, **__: object) -> subprocess.CompletedProcess[bytes]:
        raise FileNotFoundError("pg_dump")

    spec = parse_db_uri("postgresql://u:p@localhost/db")
    with pytest.raises(DatabaseBackupError, match="not found in PATH"):
        dump_database(spec, tmp_path, runner=missing_runner, which=lambda _: None)
