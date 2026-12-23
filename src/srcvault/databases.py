"""Pluggable database backup adapters (SQLite hot-backup, PostgreSQL, MySQL/MariaDB, MongoDB)."""

from __future__ import annotations

import hashlib
import os
import pathlib
import re
import shutil
import sqlite3
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import unquote, urlparse

from srcvault.errors import DatabaseBackupError

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_.-]+")


@dataclass(frozen=True, slots=True)
class DatabaseSpec:
    """Normalized database connection spec parsed from a URI."""

    engine: str  # "sqlite" | "postgresql" | "mysql" | "mongodb"
    target: str  # original URI or normalized path
    name: str
    host: str | None = None
    port: int | None = None
    username: str | None = None
    password: str | None = None
    database: str | None = None


@dataclass(frozen=True, slots=True)
class DatabaseDumpResult:
    """Metadata describing a completed database dump artifact."""

    name: str
    engine: str
    archive_entry: str
    local_path: pathlib.Path
    size_bytes: int
    sha256: str
    duration_ms: float

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "engine": self.engine,
            "archive_entry": self.archive_entry,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "duration_ms": self.duration_ms,
        }


def _sanitize_name(raw: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", raw.strip()).strip("_.")
    return cleaned or "database"


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_db_uri(uri: str) -> DatabaseSpec:
    """Parse ``sqlite:///...``, ``postgresql://...``, ``mysql://...``, or ``mongodb://...``."""
    raw = uri.strip()
    if not raw:
        raise DatabaseBackupError("Database URI cannot be empty.")

    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()

    if scheme == "sqlite":
        # Support sqlite:///relative/or/abs.db and sqlite:////abs/path.db
        if raw.startswith("sqlite:////"):
            db_path = raw[len("sqlite:///") :]
        elif raw.startswith("sqlite:///"):
            db_path = raw[len("sqlite:///") :]
        else:
            db_path = parsed.path
        if not db_path:
            raise DatabaseBackupError(f"Invalid SQLite URI '{uri}': missing database file path.")
        name = _sanitize_name(pathlib.Path(db_path).name)
        return DatabaseSpec(engine="sqlite", target=db_path, name=name, database=db_path)

    if scheme in ("postgresql", "postgres"):
        db_name = unquote(parsed.path.lstrip("/")) or "postgres"
        return DatabaseSpec(
            engine="postgresql",
            target=raw,
            name=_sanitize_name(f"pg_{db_name}"),
            host=parsed.hostname,
            port=parsed.port,
            username=unquote(parsed.username) if parsed.username else None,
            password=unquote(parsed.password) if parsed.password else None,
            database=db_name,
        )

    if scheme in ("mysql", "mariadb"):
        db_name = unquote(parsed.path.lstrip("/")) or "mysql"
        return DatabaseSpec(
            engine="mysql",
            target=raw,
            name=_sanitize_name(f"mysql_{db_name}"),
            host=parsed.hostname,
            port=parsed.port,
            username=unquote(parsed.username) if parsed.username else None,
            password=unquote(parsed.password) if parsed.password else None,
            database=db_name,
        )

    if scheme in ("mongodb", "mongodb+srv"):
        db_name = unquote(parsed.path.lstrip("/")) or "mongo"
        return DatabaseSpec(
            engine="mongodb",
            target=raw,
            name=_sanitize_name(f"mongo_{db_name}"),
            host=parsed.hostname,
            port=parsed.port,
            username=unquote(parsed.username) if parsed.username else None,
            password=unquote(parsed.password) if parsed.password else None,
            database=db_name,
        )

    raise DatabaseBackupError(
        f"Unsupported database URI scheme '{scheme}'. Expected sqlite, postgresql, mysql, mariadb, or mongodb."
    )


def backup_sqlite(source_path: pathlib.Path, output_file: pathlib.Path) -> pathlib.Path:
    """Perform a consistent online hot-backup using Python stdlib ``sqlite3.Connection.backup()``."""
    src = source_path.resolve()
    if not src.is_file():
        raise DatabaseBackupError(f"SQLite database file not found: {src}")

    output_file.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    try:
        dst_conn = sqlite3.connect(str(output_file))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    except sqlite3.Error as exc:
        raise DatabaseBackupError(f"SQLite backup failed for '{src}': {exc}") from exc
    finally:
        src_conn.close()
    return output_file


def _run_dump_tool(
    cmd: list[str],
    *,
    env: dict[str, str],
    stdout_path: pathlib.Path | None = None,
    engine_label: str,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    try:
        if stdout_path is not None:
            with stdout_path.open("wb") as out_fh:
                proc = runner(cmd, env=env, stdout=out_fh, stderr=subprocess.PIPE, check=False)
        else:
            proc = runner(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    except FileNotFoundError as exc:
        raise DatabaseBackupError(f"Required CLI tool '{cmd[0]}' not found in PATH for {engine_label} backup.") from exc

    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="ignore").strip() if proc.stderr else f"exit code {proc.returncode}"
        raise DatabaseBackupError(f"{engine_label} dump failed: {err}")


def dump_database(
    spec: DatabaseSpec,
    output_dir: pathlib.Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    which: Callable[[str], str | None] = shutil.which,
) -> DatabaseDumpResult:
    """Execute the matching adapter for ``spec`` and return archive metadata."""
    start = time.perf_counter()
    output_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()

    if spec.engine == "sqlite":
        out_path = output_dir / (spec.name if spec.name.endswith((".sqlite", ".sqlite3", ".db")) else f"{spec.name}.sqlite3")
        backup_sqlite(pathlib.Path(spec.target), out_path)

    elif spec.engine == "postgresql":
        bin_name = which("pg_dump") or "pg_dump"
        out_path = output_dir / f"{spec.name}.sql"
        cmd = [bin_name, "--no-owner", "--no-privileges"]
        if spec.host:
            cmd.extend(["-h", spec.host])
        if spec.port is not None:
            cmd.extend(["-p", str(spec.port)])
        if spec.username:
            cmd.extend(["-U", spec.username])
        if spec.database:
            cmd.extend(["-d", spec.database])
        # Never expose passwords in process argv
        if spec.password:
            env["PGPASSWORD"] = spec.password
        _run_dump_tool(cmd, env=env, stdout_path=out_path, engine_label="PostgreSQL", runner=runner)

    elif spec.engine == "mysql":
        bin_name = which("mysqldump") or which("mariadb-dump") or "mysqldump"
        out_path = output_dir / f"{spec.name}.sql"
        cmd = [bin_name, "--single-transaction", "--routines", "--triggers"]
        if spec.host:
            cmd.extend(["-h", spec.host])
        if spec.port is not None:
            cmd.extend(["-P", str(spec.port)])
        if spec.username:
            cmd.extend(["-u", spec.username])
        if spec.database:
            cmd.append(spec.database)
        # Never expose passwords in process argv
        if spec.password:
            env["MYSQL_PWD"] = spec.password
        _run_dump_tool(cmd, env=env, stdout_path=out_path, engine_label="MySQL/MariaDB", runner=runner)

    elif spec.engine == "mongodb":
        bin_name = which("mongodump") or "mongodump"
        out_path = output_dir / f"{spec.name}.archive.gz"
        cmd = [bin_name, f"--uri={spec.target}", f"--archive={out_path}", "--gzip"]
        _run_dump_tool(cmd, env=env, stdout_path=None, engine_label="MongoDB", runner=runner)

    else:
        raise DatabaseBackupError(f"Unsupported database engine: {spec.engine}")

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
    size = out_path.stat().st_size if out_path.is_file() else 0
    sha = _sha256_file(out_path) if out_path.is_file() else ""

    return DatabaseDumpResult(
        name=spec.name,
        engine=spec.engine,
        archive_entry=f"_databases/{out_path.name}",
        local_path=out_path,
        size_bytes=size,
        sha256=sha,
        duration_ms=elapsed_ms,
    )
