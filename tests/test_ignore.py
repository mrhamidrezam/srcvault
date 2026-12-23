"""Tests for Git-wildmatch ignore rules, nested .gitignore, negation, bloat, and secret guard."""

from __future__ import annotations

import pathlib

from srcvault.ignore import IgnoreEngine


def test_default_bloat_and_secret_guard(tmp_path: pathlib.Path) -> None:
    engine = IgnoreEngine(tmp_path)

    assert engine.evaluate("node_modules", is_dir=True).ignored is True
    assert engine.evaluate("node_modules/react/index.js").reason == "bloat"
    assert engine.evaluate(".venv/lib/python.py").ignored is True
    assert engine.evaluate("src/__pycache__/a.pyc").ignored is True

    assert engine.evaluate(".env").reason == "secret"
    assert engine.evaluate(".env.production").reason == "secret"
    assert engine.evaluate("certs/private.pem").reason == "secret"
    assert engine.evaluate("id_ed25519").reason == "secret"
    # Example env templates MUST remain included
    assert engine.evaluate(".env.example").ignored is False
    assert engine.evaluate(".env.template").ignored is False
    assert engine.evaluate("src/main.py").ignored is False


def test_nested_gitignore_and_negation(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text("*.gen.py\n!keep.gen.py\n/root_only.txt\n", encoding="utf-8")
    sub = tmp_path / "pkg"
    sub.mkdir()
    (sub / ".gitignore").write_text("local_cache/\n", encoding="utf-8")

    engine = IgnoreEngine(tmp_path, include_default_ignores=False, exclude_secrets=False)
    engine.load_directory_ignore_files("pkg")

    assert engine.evaluate("a.gen.py").ignored is True
    assert engine.evaluate("keep.gen.py").ignored is False
    assert engine.evaluate("root_only.txt").ignored is True
    assert engine.evaluate("pkg/root_only.txt").ignored is False
    assert engine.evaluate("pkg/local_cache", is_dir=True).ignored is True
    assert engine.evaluate("other/local_cache", is_dir=True).ignored is False


def test_extra_ignores_and_includes(tmp_path: pathlib.Path) -> None:
    engine = IgnoreEngine(
        tmp_path,
        extra_ignores=("uploads/", "*.bak"),
        extra_includes=("uploads/keep.txt",),
    )

    assert engine.evaluate("uploads/a.png").ignored is True
    assert engine.evaluate("uploads/keep.txt").ignored is False
    assert engine.evaluate("db.bak").ignored is True
