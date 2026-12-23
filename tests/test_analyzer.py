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
    assert report.binary_files >= 1
    assert int(report.languages["Python"]["code"]) >= 1
    # Ensure credentials never appear in report JSON or summary
    assert "super_secret_pw" not in str(report.to_dict())
    assert "super_secret_pw" not in report.format_summary()
    assert any(p.name == "app.py" for p in included)


def test_analyze_counts_loc_comments_blanks_binary_and_minified(tmp_path: pathlib.Path) -> None:
    (tmp_path / "app.py").write_text(
        '"""Module docstring.\n'
        'Second docstring line.\n'
        '"""\n'
        "\n"
        "# Single line comment\n"
        "def greet(name: str) -> str:\n"
        "    return f'hello {name}'\n"
        "\n"
        "print(greet('srcvault'))\n",
        encoding="utf-8",
    )
    (tmp_path / "ui.css").write_text(
        "/* Header styles\n"
        " * continued */\n"
        "\n"
        "body { color: #fff; }\n"
        "/* inline block */\n",
        encoding="utf-8",
    )
    (tmp_path / "index.html").write_text(
        "<!-- Page root -->\n"
        "<html>\n"
        "  <!--\n"
        "  Multi-line comment\n"
        "  -->\n"
        "  <body>ok</body>\n"
        "</html>\n",
        encoding="utf-8",
    )
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 64)
    (tmp_path / "bundle.min.js").write_text("var a=1;" * 400 + "\n", encoding="utf-8")

    report, _ = analyze_project(tmp_path)

    py = report.languages["Python"]
    assert (py["lines"], py["code"], py["comments"], py["blanks"]) == (9, 3, 4, 2)

    css = report.languages["CSS"]
    assert (css["lines"], css["code"], css["comments"], css["blanks"]) == (5, 1, 3, 1)

    html = report.languages["HTML"]
    assert (html["lines"], html["code"], html["comments"], html["blanks"]) == (7, 3, 4, 0)

    assert report.binary_files == 1
    assert "bundle.min.js" in report.minified_files
    assert report.total_lines == report.code_lines + report.comment_lines + report.blank_lines

    sizes = [int(item["bytes"]) for item in report.largest_files]
    assert sizes == sorted(sizes, reverse=True)
    assert report.largest_files[0]["path"] == "bundle.min.js"

    summary = report.format_summary()
    for token in ("Language", "Code", "Comments", "Blanks", "Total", "Largest", "Binary", "Minified"):
        assert token in summary
