"""Tests for project stack detection, bloat math, secret detection, and SQLite magic-header scan."""

from __future__ import annotations

import pathlib
import sqlite3

from srcvault import analyze_project


def test_analyze_detects_stack_bloat_secrets_and_db_hints(tmp_path: pathlib.Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname="x"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name":"x"}', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "node_modules" / "dep" / "index.js").write_text("x" * 10_000, encoding="utf-8")
    (tmp_path / ".env").write_text(
        "DATABASE_URL=postgresql://admin:super_secret_pw@db.internal:5432/prod\n",
        encoding="utf-8",
    )

    # Real SQLite file
    real_db = tmp_path / "app.sqlite3"
    conn = sqlite3.connect(real_db)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()

    # Fake .db file (must NOT be flagged as SQLite)
    (tmp_path / "fake.db").write_text("not really sqlite", encoding="utf-8")

    report, included = analyze_project(tmp_path)
    assert "Python" in report.detected_stacks
    assert "Node.js" in report.detected_stacks
    assert report.excluded_files >= 2
    assert report.saved_percent > 50.0
    assert ".env" in report.detected_secrets
    assert "app.sqlite3" in report.discovered_sqlite_dbs
    assert "fake.db" not in report.discovered_sqlite_dbs
    assert report.detected_db_hints == ("postgresql",)
    # Ensure credentials never appear in report JSON or summary
    assert "super_secret_pw" not in str(report.to_dict())
    assert "super_secret_pw" not in report.format_summary()
    assert any(p.name == "app.py" for p in included)
