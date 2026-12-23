"""Tests for archive creation (.zip/.tar.gz), reproducible hashes, manifest tamper checks, Zip-Slip, and pruning."""

from __future__ import annotations

import os
import pathlib
import sqlite3
import zipfile

import pytest

from srcvault import (
    IntegrityError,
    UnsafePathError,
    create_backup,
    prune_backups,
    restore_archive,
    verify_archive,
)


def _make_sample_project(root: pathlib.Path) -> None:
    (root / "src").mkdir(parents=True)
    (root / "node_modules").mkdir()
    (root / "src" / "index.py").write_text("VALUE = 42\n", encoding="utf-8")
    (root / "README.md").write_text("# Sample\n", encoding="utf-8")
    (root / "node_modules" / "huge.js").write_text("z" * 5000, encoding="utf-8")
    (root / ".env").write_text("SECRET=123\n", encoding="utf-8")
    conn = sqlite3.connect(root / "state.sqlite3")
    conn.execute("CREATE TABLE kv (k TEXT, v TEXT)")
    conn.execute("INSERT INTO kv VALUES ('a', '1')")
    conn.commit()
    conn.close()


@pytest.mark.parametrize("fmt", ["zip", "tar.gz"])
def test_backup_verify_restore_roundtrip(tmp_path: pathlib.Path, fmt: str) -> None:
    proj = tmp_path / "proj"
    _make_sample_project(proj)

    archive = tmp_path / f"out.{fmt}"
    res = create_backup(proj, archive, format=fmt, include_sqlite=True)
    assert res.archive_size_bytes > 0
    assert "_databases/state.sqlite3" in res.databases_included

    check = verify_archive(archive)
    assert check.valid is True
    assert check.checked_databases == 1

    restored = tmp_path / f"restored_{fmt.replace('.', '_')}"
    r_res = restore_archive(archive, restored)
    assert r_res.verified is True
    assert (restored / "src" / "index.py").read_text(encoding="utf-8") == "VALUE = 42\n"
    assert not (restored / ".env").exists()
    assert not (restored / "node_modules").exists()
    assert (restored / "_databases" / "state.sqlite3").is_file()


def test_reproducible_backups_produce_identical_sha256(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    _make_sample_project(proj)

    a1 = tmp_path / "repro1.zip"
    a2 = tmp_path / "repro2.zip"
    r1 = create_backup(proj, a1, reproducible=True)
    r2 = create_backup(proj, a2, reproducible=True)

    assert r1.archive_sha256 == r2.archive_sha256


def test_self_archiving_inside_project_root_is_excluded(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    _make_sample_project(proj)

    inside_out = proj / "backup_inside.zip"
    create_backup(proj, inside_out)
    check = verify_archive(inside_out)
    assert check.valid is True
    assert "backup_inside.zip" not in check.manifest["files"]  # type: ignore[operator]


def test_corrupted_archive_fails_verification(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    _make_sample_project(proj)

    clean = tmp_path / "clean.zip"
    create_backup(proj, clean)

    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(clean, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "src/index.py":
                data = b"TAMPERED = 999\n"
            zout.writestr(info, data)

    check = verify_archive(tampered)
    assert check.valid is False
    assert check.corrupted_entries == ("src/index.py",)

    with pytest.raises(IntegrityError):
        restore_archive(tampered, tmp_path / "out_bad", verify=True)


def test_restore_blocks_zip_slip_traversal(tmp_path: pathlib.Path) -> None:
    malicious = tmp_path / "evil.zip"
    with zipfile.ZipFile(malicious, "w") as zf:
        zf.writestr("../escape.txt", "pwned")

    with pytest.raises(UnsafePathError):
        restore_archive(malicious, tmp_path / "safe_dest", verify=False)


def test_prune_backups_retains_newest(tmp_path: pathlib.Path) -> None:
    for idx in range(5):
        f = tmp_path / f"app_backup_{idx}.zip"
        f.write_bytes(b"zip")
        os.utime(f, (1_700_000_000 + idx * 100, 1_700_000_000 + idx * 100))

    dry = prune_backups(tmp_path, prefix="app_", keep=2, dry_run=True)
    assert len(dry.kept) == 2
    assert len(dry.removed) == 3
    assert len(list(tmp_path.glob("app_*.zip"))) == 5

    real = prune_backups(tmp_path, prefix="app_", keep=2, dry_run=False)
    assert len(real.removed) == 3
    remaining = sorted(p.name for p in tmp_path.glob("app_*.zip"))
    assert remaining == ["app_backup_3.zip", "app_backup_4.zip"]
