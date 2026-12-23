"""Subprocess CLI tests for ``python -m srcvault``."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    src_path = str(ROOT / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    return subprocess.run(
        [sys.executable, "-m", "srcvault", *args],
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def test_cli_version() -> None:
    proc = _run_cli("--version")
    assert proc.returncode == 0
    assert "srcvault 0.2.0" in proc.stdout


def test_cli_analyze_backup_verify_restore_prune(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "demo"
    (proj / "src").mkdir(parents=True)
    (proj / "node_modules").mkdir()
    (proj / "src" / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (proj / "node_modules" / "x.js").write_text("x" * 2048, encoding="utf-8")

    an = _run_cli("analyze", str(proj), "--json")
    assert an.returncode == 0
    an_data = json.loads(an.stdout)
    assert an_data["included_files"] == 1
    assert an_data["excluded_files"] == 1
    assert an_data["code_lines"] == 1
    assert "Python" in an_data["languages"]

    an_txt = _run_cli("analyze", str(proj))
    assert an_txt.returncode == 0
    assert "Language" in an_txt.stdout
    assert "Python" in an_txt.stdout

    backups_dir = tmp_path / "backups"
    backups_dir.mkdir()
    archive = backups_dir / "demo_v1.zip"

    bk = _run_cli("backup", str(proj), "-o", str(archive), "--reproducible", "--json")
    assert bk.returncode == 0
    assert archive.is_file()

    vf = _run_cli("verify", str(archive), "--json")
    assert vf.returncode == 0
    assert json.loads(vf.stdout)["valid"] is True

    restored = tmp_path / "restored"
    rs = _run_cli("restore", str(archive), str(restored), "--json")
    assert rs.returncode == 0
    assert (restored / "src" / "main.py").is_file()

    pr = _run_cli("prune", str(backups_dir), "--prefix", "demo_", "--keep", "0", "--dry-run", "--json")
    assert pr.returncode == 0
    assert len(json.loads(pr.stdout)["removed"]) == 1
