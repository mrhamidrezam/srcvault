"""Clean archive creation (.zip/.tar.*), SHA-256 manifest verification, safe restore, and retention pruning."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import pathlib
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass

from srcvault.analyzer import AnalysisReport, analyze_project
from srcvault.config import SUPPORTED_FORMATS, load_config
from srcvault.databases import DatabaseDumpResult, dump_database, parse_db_uri
from srcvault.errors import ArchiveError, ConfigError, IntegrityError, UnsafePathError

MANIFEST_NAME = "srcvault-manifest.json"
MANIFEST_SCHEMA_VERSION = "1.0"
TOOL_VERSION = "0.2.0"
_REPRODUCIBLE_ZIP_DT = (2026, 1, 1, 0, 0, 0)
_REPRODUCIBLE_EPOCH = 1_767_225_600  # 2026-01-01T00:00:00Z
_BACKUP_EXTENSIONS = (".zip", ".tar.gz", ".tar.bz2", ".tar.xz")


@dataclass(frozen=True, slots=True)
class BackupResult:
    """Summary returned by ``create_backup()``."""

    archive_path: str | None
    format: str
    dry_run: bool
    reproducible: bool
    included_files: int
    excluded_files: int
    included_bytes: int
    excluded_bytes: int
    saved_percent: float
    archive_size_bytes: int
    archive_sha256: str | None
    databases_included: tuple[str, ...]
    report: AnalysisReport

    def to_dict(self) -> dict[str, object]:
        return {
            "archive_path": self.archive_path,
            "format": self.format,
            "dry_run": self.dry_run,
            "reproducible": self.reproducible,
            "included_files": self.included_files,
            "excluded_files": self.excluded_files,
            "included_bytes": self.included_bytes,
            "excluded_bytes": self.excluded_bytes,
            "saved_percent": self.saved_percent,
            "archive_size_bytes": self.archive_size_bytes,
            "archive_sha256": self.archive_sha256,
            "databases_included": list(self.databases_included),
            "detected_stacks": list(self.report.detected_stacks),
        }


@dataclass(frozen=True, slots=True)
class VerificationReport:
    """Result of verifying every archive member against ``srcvault-manifest.json``."""

    archive_path: str
    valid: bool
    checked_files: int
    checked_databases: int
    missing_entries: tuple[str, ...]
    corrupted_entries: tuple[str, ...]
    unexpected_entries: tuple[str, ...]
    manifest: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return {
            "archive_path": self.archive_path,
            "valid": self.valid,
            "checked_files": self.checked_files,
            "checked_databases": self.checked_databases,
            "missing_entries": list(self.missing_entries),
            "corrupted_entries": list(self.corrupted_entries),
            "unexpected_entries": list(self.unexpected_entries),
        }


@dataclass(frozen=True, slots=True)
class RestoreResult:
    """Result returned by ``restore_archive()``."""

    archive_path: str
    destination: str
    restored_files: int
    verified: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "archive_path": self.archive_path,
            "destination": self.destination,
            "restored_files": self.restored_files,
            "verified": self.verified,
        }


@dataclass(frozen=True, slots=True)
class PruneResult:
    """Result returned by ``prune_backups()``."""

    directory: str
    kept: tuple[str, ...]
    removed: tuple[str, ...]
    dry_run: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "directory": self.directory,
            "kept": list(self.kept),
            "removed": list(self.removed),
            "dry_run": self.dry_run,
        }


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_stream(stream: io.BufferedReader | io.IOBase) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        size += len(chunk)
        digest.update(chunk)
    return size, digest.hexdigest()


def _git_short_commit(root: pathlib.Path) -> str | None:
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            rev = proc.stdout.strip()
            return rev or None
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _detect_archive_format(path: pathlib.Path) -> str:
    low = path.name.lower()
    if low.endswith(".zip"):
        return "zip"
    if low.endswith(".tar.gz") or low.endswith(".tgz"):
        return "tar.gz"
    if low.endswith(".tar.bz2") or low.endswith(".tbz2"):
        return "tar.bz2"
    if low.endswith(".tar.xz") or low.endswith(".txz"):
        return "tar.xz"
    raise ArchiveError(f"Cannot determine archive format from filename: '{path.name}'.")


def _default_output_path(root: pathlib.Path, fmt: str, reproducible: bool) -> pathlib.Path:
    if reproducible:
        return root.parent / f"{root.name}_source.{fmt}"
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    return root.parent / f"{root.name}_backup_{stamp}.{fmt}"


def _resolve_safe_member_path(dest_root: pathlib.Path, member_name: str) -> pathlib.Path:
    """Block Zip-Slip / Tar-Slip absolute paths and ``..`` traversal escapes."""
    if not member_name or "\x00" in member_name:
        raise UnsafePathError(f"Unsafe archive member name: {member_name!r}")

    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha()):
        raise UnsafePathError(f"Absolute archive member path rejected: '{member_name}'.")

    parts = pathlib.PurePosixPath(normalized).parts
    if ".." in parts:
        raise UnsafePathError(f"Path traversal sequence rejected in archive member: '{member_name}'.")

    candidate = (dest_root / pathlib.Path(*parts)).resolve()
    root_resolved = dest_root.resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise UnsafePathError(f"Archive member '{member_name}' escapes destination root '{root_resolved}'.") from exc

    return candidate


def _write_zip(
    archive_path: pathlib.Path,
    entries: list[tuple[str, pathlib.Path]],
    manifest_bytes: bytes,
    *,
    compression_level: int,
    reproducible: bool,
) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        archive_path,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=compression_level,
    ) as zf:
        for arcname, file_path in entries:
            if reproducible:
                info = zipfile.ZipInfo(filename=arcname, date_time=_REPRODUCIBLE_ZIP_DT)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                zf.writestr(info, file_path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=compression_level)
            else:
                zf.write(file_path, arcname=arcname)

        m_info = zipfile.ZipInfo(
            filename=MANIFEST_NAME,
            date_time=_REPRODUCIBLE_ZIP_DT if reproducible else dt.datetime.now(dt.timezone.utc).timetuple()[:6],
        )
        m_info.compress_type = zipfile.ZIP_DEFLATED
        m_info.external_attr = 0o644 << 16
        zf.writestr(m_info, manifest_bytes, compress_type=zipfile.ZIP_DEFLATED, compresslevel=compression_level)


def _write_tar(
    archive_path: pathlib.Path,
    fmt: str,
    entries: list[tuple[str, pathlib.Path]],
    manifest_bytes: bytes,
    *,
    compression_level: int,
    reproducible: bool,
) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    mode_map = {"tar.gz": "w:gz", "tar.bz2": "w:bz2", "tar.xz": "w:xz"}
    open_kwargs: dict[str, object] = {}
    if fmt in ("tar.gz", "tar.bz2"):
        open_kwargs["compresslevel"] = compression_level

    with tarfile.open(archive_path, mode=mode_map[fmt], **open_kwargs) as tf:  # type: ignore[arg-type]
        for arcname, file_path in entries:
            if reproducible:
                data = file_path.read_bytes()
                ti = tarfile.TarInfo(name=arcname)
                ti.size = len(data)
                ti.mtime = _REPRODUCIBLE_EPOCH
                ti.mode = 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                tf.addfile(ti, io.BytesIO(data))
            else:
                tf.add(file_path, arcname=arcname, recursive=False)

        m_info = tarfile.TarInfo(name=MANIFEST_NAME)
        m_info.size = len(manifest_bytes)
        m_info.mtime = _REPRODUCIBLE_EPOCH if reproducible else int(dt.datetime.now(dt.timezone.utc).timestamp())
        m_info.mode = 0o644
        m_info.uid = 0
        m_info.gid = 0
        tf.addfile(m_info, io.BytesIO(manifest_bytes))


def create_backup(
    root: str | pathlib.Path = ".",
    output: str | pathlib.Path | None = None,
    *,
    format: str | None = None,
    compression_level: int | None = None,
    exclude_secrets: bool | None = None,
    include_default_ignores: bool | None = None,
    respect_gitignore: bool | None = None,
    extra_ignores: Sequence[str] = (),
    extra_includes: Sequence[str] = (),
    include_sqlite: bool | None = None,
    databases: Sequence[str] = (),
    reproducible: bool | None = None,
    dry_run: bool = False,
) -> BackupResult:
    """Analyze a project and produce a clean, checksum-verified backup archive."""
    root_path = pathlib.Path(root).resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(f"Project directory does not exist: {root_path}")

    cfg = load_config(root_path)

    eff_format = format if format is not None else cfg.format
    if eff_format not in SUPPORTED_FORMATS:
        raise ConfigError(
            f"Unsupported archive format '{eff_format}'. Expected one of: {', '.join(SUPPORTED_FORMATS)}."
        )

    eff_level = compression_level if compression_level is not None else cfg.compression_level
    if not (0 <= eff_level <= 9):
        raise ConfigError("compression_level must be between 0 and 9.")

    eff_exclude_secrets = exclude_secrets if exclude_secrets is not None else cfg.exclude_secrets
    eff_default_ignores = include_default_ignores if include_default_ignores is not None else cfg.include_default_ignores
    eff_respect_git = respect_gitignore if respect_gitignore is not None else cfg.respect_gitignore
    eff_reproducible = reproducible if reproducible is not None else cfg.reproducible
    eff_include_sqlite = include_sqlite if include_sqlite is not None else cfg.include_sqlite

    merged_ignores = (*cfg.extra_ignores, *extra_ignores)
    merged_includes = (*cfg.extra_includes, *extra_includes)
    merged_dbs = (*cfg.databases, *databases)

    if output is not None:
        out_path = pathlib.Path(output).resolve()
        if out_path.is_dir():
            out_path = out_path / _default_output_path(root_path, eff_format, eff_reproducible).name
    elif cfg.output is not None:
        cfg_out = pathlib.Path(cfg.output)
        out_path = (cfg_out if cfg_out.is_absolute() else (root_path / cfg_out)).resolve()
    else:
        out_path = _default_output_path(root_path, eff_format, eff_reproducible).resolve()

    report, source_files = analyze_project(
        root_path,
        include_default_ignores=eff_default_ignores,
        exclude_secrets=eff_exclude_secrets,
        respect_gitignore=eff_respect_git,
        extra_ignores=merged_ignores,
        extra_includes=merged_includes,
        excluded_output_path=None if dry_run else out_path,
    )

    if dry_run:
        return BackupResult(
            archive_path=str(out_path),
            format=eff_format,
            dry_run=True,
            reproducible=eff_reproducible,
            included_files=report.included_files,
            excluded_files=report.excluded_files,
            included_bytes=report.included_bytes,
            excluded_bytes=report.excluded_bytes,
            saved_percent=report.saved_percent,
            archive_size_bytes=0,
            archive_sha256=None,
            databases_included=(),
            report=report,
        )

    entries: list[tuple[str, pathlib.Path]] = []
    manifest_files: dict[str, dict[str, object]] = {}
    manifest_dbs: dict[str, dict[str, object]] = {}

    for src_path in source_files:
        rel_posix = src_path.relative_to(root_path).as_posix()
        entries.append((rel_posix, src_path))
        manifest_files[rel_posix] = {
            "size": src_path.stat().st_size,
            "sha256": _sha256_file(src_path),
        }

    with tempfile.TemporaryDirectory(prefix="srcvault_db_") as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        db_results: list[DatabaseDumpResult] = []
        seen_sqlite_targets: set[pathlib.Path] = set()

        for uri in merged_dbs:
            spec = parse_db_uri(uri)
            if spec.engine == "sqlite":
                resolved_db = pathlib.Path(spec.target)
                if not resolved_db.is_absolute():
                    resolved_db = (root_path / resolved_db).resolve()
                seen_sqlite_targets.add(resolved_db)
                spec = parse_db_uri(f"sqlite:///{resolved_db.as_posix()}")
            res = dump_database(spec, tmp_path)
            db_results.append(res)

        if eff_include_sqlite:
            for rel_sqlite in report.discovered_sqlite_dbs:
                abs_sqlite = (root_path / rel_sqlite).resolve()
                if abs_sqlite in seen_sqlite_targets:
                    continue
                seen_sqlite_targets.add(abs_sqlite)
                spec = parse_db_uri(f"sqlite:///{abs_sqlite.as_posix()}")
                res = dump_database(spec, tmp_path)
                db_results.append(res)

        for db_res in sorted(db_results, key=lambda r: r.archive_entry):
            entries.append((db_res.archive_entry, db_res.local_path))
            manifest_dbs[db_res.archive_entry] = {
                "name": db_res.name,
                "engine": db_res.engine,
                "size": db_res.size_bytes,
                "sha256": db_res.sha256,
            }

        entries.sort(key=lambda pair: pair[0])

        created_iso = (
            "2026-01-01T00:00:00+00:00"
            if eff_reproducible
            else dt.datetime.now(dt.timezone.utc).isoformat()
        )
        manifest = {
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "tool": "srcvault",
            "tool_version": TOOL_VERSION,
            "created_at_utc": created_iso,
            "project_name": report.project_name,
            "detected_stacks": list(report.detected_stacks),
            "git_commit": None if eff_reproducible else _git_short_commit(root_path),
            "reproducible": eff_reproducible,
            "code_stats": {
                "total_lines": report.total_lines,
                "code_lines": report.code_lines,
                "comment_lines": report.comment_lines,
                "blank_lines": report.blank_lines,
                "binary_files": report.binary_files,
                "languages": report.languages,
            },
            "files": dict(sorted(manifest_files.items())),
            "databases": dict(sorted(manifest_dbs.items())),
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")

        if eff_format == "zip":
            _write_zip(
                out_path,
                entries,
                manifest_bytes,
                compression_level=eff_level,
                reproducible=eff_reproducible,
            )
        else:
            _write_tar(
                out_path,
                eff_format,
                entries,
                manifest_bytes,
                compression_level=eff_level,
                reproducible=eff_reproducible,
            )

    archive_size = out_path.stat().st_size
    archive_sha = _sha256_file(out_path)

    return BackupResult(
        archive_path=str(out_path),
        format=eff_format,
        dry_run=False,
        reproducible=eff_reproducible,
        included_files=report.included_files,
        excluded_files=report.excluded_files,
        included_bytes=report.included_bytes,
        excluded_bytes=report.excluded_bytes,
        saved_percent=report.saved_percent,
        archive_size_bytes=archive_size,
        archive_sha256=archive_sha,
        databases_included=tuple(sorted(manifest_dbs.keys())),
        report=report,
    )


def verify_archive(archive_path: str | pathlib.Path) -> VerificationReport:
    """Verify every file and database entry inside an archive against its embedded SHA-256 manifest."""
    path = pathlib.Path(archive_path).resolve()
    if not path.is_file():
        raise ArchiveError(f"Archive not found: {path}")

    fmt = _detect_archive_format(path)
    actual_hashes: dict[str, tuple[int, str]] = {}
    manifest: dict[str, object] | None = None

    if fmt == "zip":
        with zipfile.ZipFile(path, mode="r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.filename == MANIFEST_NAME:
                    manifest = json.loads(zf.read(info.filename).decode("utf-8"))
                    continue
                with zf.open(info.filename, mode="r") as fh:
                    actual_hashes[info.filename] = _sha256_stream(fh)
    else:
        with tarfile.open(path, mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                if member.name == MANIFEST_NAME:
                    manifest = json.loads(extracted.read().decode("utf-8"))
                    continue
                actual_hashes[member.name] = _sha256_stream(extracted)

    if manifest is None:
        raise IntegrityError(f"Archive '{path.name}' is missing '{MANIFEST_NAME}'.")

    expected_files = manifest.get("files", {})
    expected_dbs = manifest.get("databases", {})
    if not isinstance(expected_files, dict) or not isinstance(expected_dbs, dict):
        raise IntegrityError("Malformed manifest structure: 'files' and 'databases' must be objects.")

    expected_all: dict[str, dict[str, object]] = {}
    expected_all.update(expected_files)
    expected_all.update(expected_dbs)

    missing: list[str] = []
    corrupted: list[str] = []

    for rel_name, meta in sorted(expected_all.items()):
        if rel_name not in actual_hashes:
            missing.append(rel_name)
            continue
        actual_size, actual_sha = actual_hashes[rel_name]
        if actual_sha != meta.get("sha256") or actual_size != meta.get("size"):
            corrupted.append(rel_name)

    unexpected = sorted(k for k in actual_hashes if k not in expected_all)
    valid = not missing and not corrupted and not unexpected

    return VerificationReport(
        archive_path=str(path),
        valid=valid,
        checked_files=len(expected_files),
        checked_databases=len(expected_dbs),
        missing_entries=tuple(missing),
        corrupted_entries=tuple(corrupted),
        unexpected_entries=tuple(unexpected),
        manifest=manifest,
    )


def restore_archive(
    archive_path: str | pathlib.Path,
    destination: str | pathlib.Path,
    *,
    verify: bool = True,
    include_manifest: bool = False,
) -> RestoreResult:
    """Safely extract an archive into ``destination`` with Zip-Slip / Tar-Slip protection."""
    path = pathlib.Path(archive_path).resolve()
    dest = pathlib.Path(destination).resolve()
    if not path.is_file():
        raise ArchiveError(f"Archive not found: {path}")

    if verify:
        report = verify_archive(path)
        if not report.valid:
            raise IntegrityError(
                f"Integrity verification failed for '{path.name}': "
                f"missing={len(report.missing_entries)}, corrupted={len(report.corrupted_entries)}, "
                f"unexpected={len(report.unexpected_entries)}."
            )

    fmt = _detect_archive_format(path)
    dest.mkdir(parents=True, exist_ok=True)
    restored_count = 0

    if fmt == "zip":
        with zipfile.ZipFile(path, mode="r") as zf:
            for info in zf.infolist():
                if info.filename == MANIFEST_NAME and not include_manifest:
                    continue
                target = _resolve_safe_member_path(dest, info.filename)
                # Block symlink entries encoded in Unix zip mode bits
                mode = info.external_attr >> 16
                if mode and stat.S_ISLNK(mode):
                    raise UnsafePathError(f"Refusing to extract symlink entry '{info.filename}'.")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, mode="r") as src_fh, target.open("wb") as dst_fh:
                    for chunk in iter(lambda: src_fh.read(65536), b""):
                        dst_fh.write(chunk)
                restored_count += 1
    else:
        with tarfile.open(path, mode="r:*") as tf:
            for member in tf.getmembers():
                if member.name == MANIFEST_NAME and not include_manifest:
                    continue
                if member.issym() or member.islnk():
                    raise UnsafePathError(f"Refusing to extract link entry '{member.name}'.")
                target = _resolve_safe_member_path(dest, member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with extracted, target.open("wb") as dst_fh:
                    for chunk in iter(lambda: extracted.read(65536), b""):
                        dst_fh.write(chunk)
                restored_count += 1

    return RestoreResult(
        archive_path=str(path),
        destination=str(dest),
        restored_files=restored_count,
        verified=verify,
    )


def prune_backups(
    directory: str | pathlib.Path,
    *,
    prefix: str = "",
    keep: int = 7,
    dry_run: bool = False,
) -> PruneResult:
    """Retain the newest ``keep`` backup archives in ``directory`` and remove older ones."""
    if keep < 0:
        raise ConfigError("keep must be non-negative.")

    target_dir = pathlib.Path(directory).resolve()
    if not target_dir.is_dir():
        raise NotADirectoryError(f"Backup directory does not exist: {target_dir}")

    candidates: list[pathlib.Path] = []
    for entry in target_dir.iterdir():
        if not entry.is_file():
            continue
        low = entry.name.lower()
        if not any(low.endswith(ext) for ext in _BACKUP_EXTENSIONS):
            continue
        if prefix and not entry.name.startswith(prefix):
            continue
        candidates.append(entry)

    candidates.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    to_keep = candidates[:keep]
    to_remove = candidates[keep:]

    if not dry_run:
        for old_file in to_remove:
            old_file.unlink(missing_ok=True)

    return PruneResult(
        directory=str(target_dir),
        kept=tuple(str(p) for p in to_keep),
        removed=tuple(str(p) for p in to_remove),
        dry_run=dry_run,
    )
