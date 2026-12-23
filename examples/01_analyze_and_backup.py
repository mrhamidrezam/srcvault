"""Example 1: Analyze a temporary project tree and create a clean backup ZIP."""

from __future__ import annotations

import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from srcvault import analyze_project, create_backup, verify_archive

with tempfile.TemporaryDirectory() as tmp:
    proj = pathlib.Path(tmp) / "demo_app"
    (proj / "src").mkdir(parents=True)
    (proj / "node_modules" / "pkg").mkdir(parents=True)
    (proj / "package.json").write_text('{"name": "demo-app"}', encoding="utf-8")
    (proj / "src" / "index.js").write_text("console.log('clean source');\n", encoding="utf-8")
    (proj / "node_modules" / "pkg" / "bloat.js").write_text("x" * 50_000, encoding="utf-8")
    (proj / ".env").write_text("DATABASE_URL=postgresql://user:secret@localhost/db\n", encoding="utf-8")
    (proj / ".env.example").write_text("DATABASE_URL=postgresql://user:pass@localhost/db\n", encoding="utf-8")

    report, _ = analyze_project(proj)
    print(report.format_summary())

    archive = pathlib.Path(tmp) / "demo_backup.zip"
    res = create_backup(proj, archive, reproducible=True)
    check = verify_archive(archive)
    print(f"\nCreated: {res.archive_path} ({res.archive_size_bytes} bytes)")
    print(f"Verified: {check.valid} ({check.checked_files} files checked)")
