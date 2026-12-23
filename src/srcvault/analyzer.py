"""Project structure analyzer: stack detection, bloat savings, languages, secrets, and DB discovery."""

from __future__ import annotations

import os
import pathlib
import re
from dataclasses import dataclass

from srcvault.ignore import IgnoreEngine

_SQLITE_MAGIC = b"SQLite format 3\x00"
_SQLITE_EXTS = {".sqlite", ".sqlite3", ".db"}

_STACK_MARKERS: tuple[tuple[str, str], ...] = (
    ("pyproject.toml", "Python"),
    ("requirements.txt", "Python"),
    ("setup.py", "Python"),
    ("package.json", "Node.js"),
    ("tsconfig.json", "TypeScript"),
    ("next.config.js", "Next.js"),
    ("next.config.mjs", "Next.js"),
    ("next.config.ts", "Next.js"),
    ("nuxt.config.ts", "Nuxt"),
    ("composer.json", "PHP"),
    ("artisan", "Laravel"),
    ("Cargo.toml", "Rust"),
    ("go.mod", "Go"),
    ("pom.xml", "Java/Maven"),
    ("build.gradle", "Gradle"),
    ("pubspec.yaml", "Dart/Flutter"),
    ("Gemfile", "Ruby"),
    ("Dockerfile", "Docker"),
    ("docker-compose.yml", "Docker Compose"),
    ("compose.yml", "Docker Compose"),
)

_EXTENSION_LANG: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".jsx": "JavaScript",
    ".php": "PHP",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".dart": "Dart",
    ".rb": "Ruby",
    ".cs": "C#",
    ".cpp": "C++",
    ".c": "C",
    ".h": "C/C++ Header",
    ".html": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".json": "JSON",
    ".toml": "TOML",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".sql": "SQL",
    ".sh": "Shell",
    ".ps1": "PowerShell",
    ".md": "Markdown",
}

_ENV_DB_SCHEME_RE = re.compile(
    r"^(?:DATABASE_URL|DB_URL|MONGO_URI|MONGODB_URI)\s*=\s*['\"]?(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|sqlite)(?::|\+)",
    re.IGNORECASE | re.MULTILINE,
)
_ENV_DB_CONN_RE = re.compile(
    r"^DB_CONNECTION\s*=\s*['\"]?(pgsql|postgres|mysql|mariadb|sqlite|mongodb)['\"]?",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    """Comprehensive pre-backup analysis snapshot of a project directory."""

    root: str
    project_name: str
    included_files: int
    excluded_files: int
    included_bytes: int
    excluded_bytes: int
    detected_stacks: tuple[str, ...]
    languages: dict[str, dict[str, int]]
    excluded_by_reason: dict[str, int]
    top_excluded_dirs: list[dict[str, object]]
    detected_secrets: tuple[str, ...]
    discovered_sqlite_dbs: tuple[str, ...]
    detected_db_hints: tuple[str, ...]

    @property
    def total_bytes(self) -> int:
        return self.included_bytes + self.excluded_bytes

    @property
    def saved_percent(self) -> float:
        total = self.total_bytes
        if total == 0:
            return 0.0
        return round((self.excluded_bytes / total) * 100.0, 2)

    def to_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "project_name": self.project_name,
            "included_files": self.included_files,
            "excluded_files": self.excluded_files,
            "included_bytes": self.included_bytes,
            "excluded_bytes": self.excluded_bytes,
            "saved_percent": self.saved_percent,
            "detected_stacks": list(self.detected_stacks),
            "languages": self.languages,
            "excluded_by_reason": self.excluded_by_reason,
            "top_excluded_dirs": self.top_excluded_dirs,
            "detected_secrets": list(self.detected_secrets),
            "discovered_sqlite_dbs": list(self.discovered_sqlite_dbs),
            "detected_db_hints": list(self.detected_db_hints),
        }

    def format_summary(self) -> str:
        lines = [
            f"Project : {self.project_name} ({self.root})",
            f"Stacks  : {', '.join(self.detected_stacks) if self.detected_stacks else 'Generic'}",
            f"Source  : {self.included_files} files ({_human_bytes(self.included_bytes)})",
            f"Excluded: {self.excluded_files} files ({_human_bytes(self.excluded_bytes)}) — {self.saved_percent:.1f}% bloat skipped",
        ]
        if self.top_excluded_dirs:
            top = ", ".join(f"{d['path']} ({_human_bytes(int(d['bytes']))})" for d in self.top_excluded_dirs[:5])
            lines.append(f"Top Skip: {top}")
        if self.detected_secrets:
            lines.append(f"Secrets : {len(self.detected_secrets)} guarded ({', '.join(self.detected_secrets[:4])})")
        if self.discovered_sqlite_dbs:
            lines.append(f"SQLite  : {', '.join(self.discovered_sqlite_dbs)}")
        if self.detected_db_hints:
            lines.append(f"DB Hints: {', '.join(self.detected_db_hints)} (credentials never read/logged)")
        return "\n".join(lines)


def _human_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{size} B"


def _is_sqlite_file(path: pathlib.Path) -> bool:
    if path.suffix.lower() not in _SQLITE_EXTS:
        return False
    try:
        with path.open("rb") as fh:
            return fh.read(16) == _SQLITE_MAGIC
    except OSError:
        return False


def _measure_dir_stats(directory: pathlib.Path, *, max_entries: int = 200_000) -> tuple[int, int]:
    """Fast non-recursive-stack byte and file counter for an ignored directory."""
    files = 0
    total_bytes = 0
    stack = [directory]

    while stack and files < max_entries:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(pathlib.Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            files += 1
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue

    return files, total_bytes


def _detect_stacks(root: pathlib.Path) -> tuple[str, ...]:
    found: list[str] = []
    for marker, label in _STACK_MARKERS:
        if (root / marker).exists() and label not in found:
            found.append(label)
    return tuple(found)


def _detect_env_db_hints(root: pathlib.Path) -> tuple[str, ...]:
    """Detect database engine names from ``.env`` files without capturing or exposing secrets."""
    hints: set[str] = set()
    for candidate in (".env", ".env.local", ".env.production", ".env.example"):
        env_path = root / candidate
        if not env_path.is_file():
            continue
        try:
            text = env_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in _ENV_DB_SCHEME_RE.finditer(text):
            raw = match.group(1).lower()
            hints.add(_canonical_db_hint(raw))
        for match in _ENV_DB_CONN_RE.finditer(text):
            raw = match.group(1).lower()
            hints.add(_canonical_db_hint(raw))
    return tuple(sorted(hints))


def _canonical_db_hint(raw: str) -> str:
    if raw in ("postgres", "postgresql", "pgsql"):
        return "postgresql"
    if raw in ("mysql", "mariadb"):
        return "mysql"
    if raw.startswith("mongodb"):
        return "mongodb"
    return raw


def analyze_project(
    root: str | pathlib.Path = ".",
    *,
    include_default_ignores: bool = True,
    exclude_secrets: bool = True,
    respect_gitignore: bool = True,
    extra_ignores: tuple[str, ...] = (),
    extra_includes: tuple[str, ...] = (),
    excluded_output_path: pathlib.Path | None = None,
) -> tuple[AnalysisReport, list[pathlib.Path]]:
    """Scan ``root``, classify included/excluded items, and return ``(report, included_files)``."""
    root_path = pathlib.Path(root).resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(f"Project directory does not exist: {root_path}")

    engine = IgnoreEngine(
        root_path,
        include_default_ignores=include_default_ignores,
        exclude_secrets=exclude_secrets,
        respect_gitignore=respect_gitignore,
        extra_ignores=extra_ignores,
        extra_includes=extra_includes,
    )

    resolved_output = excluded_output_path.resolve() if excluded_output_path is not None else None

    included_files_list: list[pathlib.Path] = []
    included_bytes = 0
    excluded_files = 0
    excluded_bytes = 0
    excluded_by_reason: dict[str, int] = {}
    excluded_dir_stats: list[dict[str, object]] = []
    languages: dict[str, dict[str, int]] = {}
    detected_secrets: list[str] = []
    discovered_sqlite: list[str] = []

    stack: list[pathlib.Path] = [root_path]
    while stack:
        current_dir = stack.pop()
        rel_dir = "" if current_dir == root_path else current_dir.relative_to(root_path).as_posix()
        engine.load_directory_ignore_files(rel_dir)

        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name.lower())
        except OSError:
            continue

        for entry in entries:
            entry_path = pathlib.Path(entry.path)
            if entry.is_symlink():
                continue

            rel_posix = entry_path.relative_to(root_path).as_posix()

            if resolved_output is not None and entry_path.resolve() == resolved_output:
                try:
                    sz = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    sz = 0
                excluded_files += 1
                excluded_bytes += sz
                excluded_by_reason["output_self"] = excluded_by_reason.get("output_self", 0) + 1
                continue

            if entry.is_dir(follow_symlinks=False):
                decision = engine.evaluate(rel_posix, is_dir=True)
                if decision.ignored:
                    cnt, sz = _measure_dir_stats(entry_path)
                    reason = decision.reason or "custom"
                    excluded_files += cnt
                    excluded_bytes += sz
                    excluded_by_reason[reason] = excluded_by_reason.get(reason, 0) + cnt
                    excluded_dir_stats.append(
                        {"path": rel_posix + "/", "files": cnt, "bytes": sz, "reason": reason}
                    )
                    continue
                stack.append(entry_path)
                continue

            if not entry.is_file(follow_symlinks=False):
                continue

            decision = engine.evaluate(rel_posix, is_dir=False)
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                size = 0

            if decision.ignored:
                reason = decision.reason or "custom"
                excluded_files += 1
                excluded_bytes += size
                excluded_by_reason[reason] = excluded_by_reason.get(reason, 0) + 1
                if reason == "secret":
                    detected_secrets.append(rel_posix)
                continue

            if _is_sqlite_file(entry_path):
                discovered_sqlite.append(rel_posix)

            included_files_list.append(entry_path)
            included_bytes += size

            lang = _EXTENSION_LANG.get(entry_path.suffix.lower())
            if lang is not None:
                bucket = languages.setdefault(lang, {"files": 0, "bytes": 0})
                bucket["files"] += 1
                bucket["bytes"] += size

    included_files_list.sort(key=lambda p: p.relative_to(root_path).as_posix())
    excluded_dir_stats.sort(key=lambda d: int(d["bytes"]), reverse=True)

    sorted_langs = dict(
        sorted(languages.items(), key=lambda kv: kv[1]["bytes"], reverse=True)
    )

    report = AnalysisReport(
        root=str(root_path),
        project_name=root_path.name,
        included_files=len(included_files_list),
        excluded_files=excluded_files,
        included_bytes=included_bytes,
        excluded_bytes=excluded_bytes,
        detected_stacks=_detect_stacks(root_path),
        languages=sorted_langs,
        excluded_by_reason=excluded_by_reason,
        top_excluded_dirs=excluded_dir_stats[:10],
        detected_secrets=tuple(sorted(detected_secrets)),
        discovered_sqlite_dbs=tuple(sorted(discovered_sqlite)),
        detected_db_hints=_detect_env_db_hints(root_path),
    )
    return report, included_files_list
