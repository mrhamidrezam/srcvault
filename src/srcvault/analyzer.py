"""Project structure analyzer: stack detection, bloat savings, languages, secrets, and DB discovery."""

from __future__ import annotations

import os
import pathlib
import re
from dataclasses import dataclass, field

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

_MAX_LINE_SCAN_BYTES = 10 * 1024 * 1024
_BINARY_SNIFF_BYTES = 8192

_FILENAME_LANG: dict[str, str] = {
    "dockerfile": "Dockerfile",
    "makefile": "Makefile",
    "gnumakefile": "Makefile",
    "cmakelists.txt": "CMake",
    "gemfile": "Ruby",
    "rakefile": "Ruby",
    "vagrantfile": "Ruby",
    "justfile": "Just",
    "license": "License",
}

_EXTENSION_LANG: dict[str, str] = {
    ".py": "Python",
    ".pyi": "Python",
    ".pyw": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".php": "PHP",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".dart": "Dart",
    ".rb": "Ruby",
    ".cs": "C#",
    ".cpp": "C++",
    ".cc": "C++",
    ".cxx": "C++",
    ".c": "C",
    ".h": "C/C++ Header",
    ".hpp": "C/C++ Header",
    ".hh": "C/C++ Header",
    ".swift": "Swift",
    ".scala": "Scala",
    ".lua": "Lua",
    ".r": "R",
    ".pl": "Perl",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".zig": "Zig",
    ".html": "HTML",
    ".htm": "HTML",
    ".xml": "XML",
    ".svg": "SVG",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sass": "Sass",
    ".less": "Less",
    ".json": "JSON",
    ".jsonc": "JSON",
    ".toml": "TOML",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".ini": "INI",
    ".cfg": "INI",
    ".sql": "SQL",
    ".graphql": "GraphQL",
    ".gql": "GraphQL",
    ".proto": "Protobuf",
    ".tf": "Terraform",
    ".dockerfile": "Dockerfile",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
    ".fish": "Shell",
    ".ps1": "PowerShell",
    ".bat": "Batch",
    ".cmd": "Batch",
    ".md": "Markdown",
    ".txt": "Plain Text",
}


@dataclass(frozen=True, slots=True)
class _CommentSyntax:
    line_prefixes: tuple[str, ...] = ()
    block_delimiters: tuple[tuple[str, str], ...] = ()
    docstrings: tuple[str, ...] = ()


_C_STYLE = _CommentSyntax(line_prefixes=("//",), block_delimiters=(("/*", "*/"),))
_HASH_STYLE = _CommentSyntax(line_prefixes=("#",))
_MARKUP_STYLE = _CommentSyntax(block_delimiters=(("<!--", "-->"),))

_LANG_COMMENT_SYNTAX: dict[str, _CommentSyntax] = {
    "Python": _CommentSyntax(line_prefixes=("#",), docstrings=('"""', "'''")),
    "Ruby": _HASH_STYLE,
    "Shell": _HASH_STYLE,
    "PowerShell": _HASH_STYLE,
    "YAML": _HASH_STYLE,
    "TOML": _HASH_STYLE,
    "Dockerfile": _HASH_STYLE,
    "Makefile": _HASH_STYLE,
    "CMake": _HASH_STYLE,
    "Perl": _HASH_STYLE,
    "Elixir": _HASH_STYLE,
    "R": _HASH_STYLE,
    "GraphQL": _HASH_STYLE,
    "Just": _HASH_STYLE,
    "JavaScript": _C_STYLE,
    "TypeScript": _C_STYLE,
    "Go": _C_STYLE,
    "Rust": _C_STYLE,
    "Java": _C_STYLE,
    "Kotlin": _C_STYLE,
    "Dart": _C_STYLE,
    "C#": _C_STYLE,
    "C++": _C_STYLE,
    "C": _C_STYLE,
    "C/C++ Header": _C_STYLE,
    "Swift": _C_STYLE,
    "Scala": _C_STYLE,
    "Zig": _C_STYLE,
    "Protobuf": _C_STYLE,
    "Terraform": _CommentSyntax(line_prefixes=("#", "//"), block_delimiters=(("/*", "*/"),)),
    "PHP": _CommentSyntax(line_prefixes=("//", "#"), block_delimiters=(("/*", "*/"),)),
    "CSS": _CommentSyntax(block_delimiters=(("/*", "*/"),)),
    "SCSS": _C_STYLE,
    "Less": _C_STYLE,
    "Sass": _C_STYLE,
    "HTML": _MARKUP_STYLE,
    "XML": _MARKUP_STYLE,
    "SVG": _MARKUP_STYLE,
    "Vue": _CommentSyntax(line_prefixes=("//",), block_delimiters=(("<!--", "-->"), ("/*", "*/"))),
    "Svelte": _CommentSyntax(line_prefixes=("//",), block_delimiters=(("<!--", "-->"), ("/*", "*/"))),
    "SQL": _CommentSyntax(line_prefixes=("--",), block_delimiters=(("/*", "*/"),)),
    "Lua": _CommentSyntax(line_prefixes=("--",), block_delimiters=(("--[[", "]]"),)),
    "INI": _CommentSyntax(line_prefixes=(";", "#")),
    "Batch": _CommentSyntax(line_prefixes=("::", "REM ", "rem ")),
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
    languages: dict[str, dict[str, int | float]]
    excluded_by_reason: dict[str, int]
    top_excluded_dirs: list[dict[str, object]]
    detected_secrets: tuple[str, ...]
    discovered_sqlite_dbs: tuple[str, ...]
    detected_db_hints: tuple[str, ...]
    total_lines: int = 0
    code_lines: int = 0
    comment_lines: int = 0
    blank_lines: int = 0
    binary_files: int = 0
    minified_files: tuple[str, ...] = ()
    largest_files: list[dict[str, object]] = field(default_factory=list)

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
            "total_lines": self.total_lines,
            "code_lines": self.code_lines,
            "comment_lines": self.comment_lines,
            "blank_lines": self.blank_lines,
            "binary_files": self.binary_files,
            "minified_files": list(self.minified_files),
            "largest_files": self.largest_files,
        }

    def format_summary(self) -> str:
        source_line = f"Source  : {self.included_files} files ({_human_bytes(self.included_bytes)})"
        if self.total_lines > 0:
            source_line += (
                f" — {self.total_lines:,} lines "
                f"({self.code_lines:,} code, {self.comment_lines:,} comments, {self.blank_lines:,} blanks)"
            )
        lines = [
            f"Project : {self.project_name} ({self.root})",
            f"Stacks  : {', '.join(self.detected_stacks) if self.detected_stacks else 'Generic'}",
            source_line,
            f"Excluded: {self.excluded_files} files ({_human_bytes(self.excluded_bytes)}) — {self.saved_percent:.1f}% bloat skipped",
        ]
        if self.binary_files > 0:
            lines.append(f"Binary  : {self.binary_files} files skipped from line counting")
        if self.minified_files:
            preview = ", ".join(self.minified_files[:3])
            extra = f" (+{len(self.minified_files) - 3} more)" if len(self.minified_files) > 3 else ""
            lines.append(f"Minified: {len(self.minified_files)} files ({preview}{extra})")
        if self.top_excluded_dirs:
            top = ", ".join(f"{d['path']} ({_human_bytes(int(d['bytes']))})" for d in self.top_excluded_dirs[:5])
            lines.append(f"Top Skip: {top}")
        if self.detected_secrets:
            lines.append(f"Secrets : {len(self.detected_secrets)} guarded ({', '.join(self.detected_secrets[:4])})")
        if self.discovered_sqlite_dbs:
            lines.append(f"SQLite  : {', '.join(self.discovered_sqlite_dbs)}")
        if self.detected_db_hints:
            lines.append(f"DB Hints: {', '.join(self.detected_db_hints)} (credentials never read/logged)")
        if self.largest_files:
            top_files = ", ".join(
                f"{f['path']} ({_human_bytes(int(f['bytes']))}, {int(f['lines']):,} ln)"
                for f in self.largest_files[:3]
            )
            lines.append(f"Largest : {top_files}")
        if self.languages:
            lines.append("")
            lines.append(f"{'Language':<18} {'Files':>6} {'Lines':>9} {'Code':>9} {'Comments':>9} {'Blanks':>8} {'Share':>8}")
            lines.append("-" * 74)
            total_lang_files = 0
            for lang_name, stats in self.languages.items():
                f_cnt = int(stats.get("files", 0))
                total_lang_files += f_cnt
                l_cnt = int(stats.get("lines", 0))
                c_cnt = int(stats.get("code", 0))
                cm_cnt = int(stats.get("comments", 0))
                bl_cnt = int(stats.get("blanks", 0))
                pct = float(stats.get("percent", 0.0))
                lines.append(
                    f"{lang_name:<18} {f_cnt:>6,} {l_cnt:>9,} {c_cnt:>9,} {cm_cnt:>9,} {bl_cnt:>8,} {pct:>7.1f}%"
                )
            lines.append("-" * 74)
            lines.append(
                f"{'Total':<18} {total_lang_files:>6,} {self.total_lines:>9,} {self.code_lines:>9,} "
                f"{self.comment_lines:>9,} {self.blank_lines:>8,} {'100.0%':>8}"
            )
        return "\n".join(lines)


def _human_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{size} B"


def _detect_language(path: pathlib.Path) -> str | None:
    name_low = path.name.lower()
    if name_low in _FILENAME_LANG:
        return _FILENAME_LANG[name_low]
    if name_low.startswith("dockerfile."):
        return "Dockerfile"
    return _EXTENSION_LANG.get(path.suffix.lower())


def _is_binary_sample(sample: bytes) -> bool:
    return b"\x00" in sample


def _is_minified_text(path: pathlib.Path, lines: list[str]) -> bool:
    name_low = path.name.lower()
    if name_low.endswith((".min.js", ".min.css")):
        return True
    if not lines or path.suffix.lower() not in {".js", ".mjs", ".cjs", ".css"}:
        return False
    total_chars = sum(len(ln) for ln in lines)
    avg_len = total_chars / len(lines)
    if avg_len > 400:
        return True
    if len(lines) <= 5 and max(len(ln) for ln in lines) > 2000:
        return True
    return False


def _analyze_file_content(
    path: pathlib.Path,
    language: str | None,
    size: int,
) -> tuple[int, int, int, int, bool, bool]:
    """Return ``(total_lines, code_lines, comment_lines, blank_lines, is_binary, is_minified)``."""
    try:
        with path.open("rb") as fh:
            sample = fh.read(_BINARY_SNIFF_BYTES)
            if _is_binary_sample(sample):
                return 0, 0, 0, 0, True, False
            if size == 0 or not sample:
                return 0, 0, 0, 0, False, False
            if size > _MAX_LINE_SCAN_BYTES:
                return 0, 0, 0, 0, True, False
            raw = sample + fh.read()
    except OSError:
        return 0, 0, 0, 0, True, False

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if not lines:
        return 0, 0, 0, 0, False, False

    minified = _is_minified_text(path, lines)
    if minified:
        blanks = sum(1 for ln in lines if not ln.strip())
        code = len(lines) - blanks
        return len(lines), code, 0, blanks, False, True

    syntax = _LANG_COMMENT_SYNTAX.get(language) if language is not None else None
    code = 0
    comments = 0
    blanks = 0
    in_block_end: str | None = None

    for line in lines:
        stripped = line.strip()
        if not stripped:
            blanks += 1
            continue

        if syntax is None:
            code += 1
            continue

        if in_block_end is not None:
            comments += 1
            if in_block_end in stripped:
                in_block_end = None
            continue

        if syntax.line_prefixes and stripped.startswith(syntax.line_prefixes):
            comments += 1
            continue

        matched_block = False
        for start_tok, end_tok in syntax.block_delimiters:
            if stripped.startswith(start_tok):
                comments += 1
                if end_tok not in stripped[len(start_tok):]:
                    in_block_end = end_tok
                matched_block = True
                break
        if matched_block:
            continue

        matched_doc = False
        for doc in syntax.docstrings:
            for prefix in (doc, f"r{doc}", f"u{doc}", f"f{doc}"):
                if stripped.startswith(prefix):
                    comments += 1
                    idx = stripped.find(doc)
                    if doc not in stripped[idx + len(doc):]:
                        in_block_end = doc
                    matched_doc = True
                    break
            if matched_doc:
                break
        if matched_doc:
            continue

        code += 1

    return len(lines), code, comments, blanks, False, False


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
    languages: dict[str, dict[str, int | float]] = {}
    detected_secrets: list[str] = []
    discovered_sqlite: list[str] = []
    total_lines = 0
    code_lines = 0
    comment_lines = 0
    blank_lines = 0
    binary_files = 0
    minified_files: list[str] = []
    file_sizes_meta: list[dict[str, object]] = []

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

            lang = _detect_language(entry_path)
            f_lines, f_code, f_comments, f_blanks, is_binary, is_minified = _analyze_file_content(
                entry_path,
                lang,
                size,
            )
            file_sizes_meta.append(
                {
                    "path": rel_posix,
                    "bytes": size,
                    "lines": f_lines,
                    "language": lang or "Binary" if is_binary else (lang or "Other"),
                }
            )
            if is_binary:
                binary_files += 1
                continue

            total_lines += f_lines
            code_lines += f_code
            comment_lines += f_comments
            blank_lines += f_blanks
            if is_minified:
                minified_files.append(rel_posix)

            bucket_name = lang or "Other"
            bucket = languages.setdefault(
                bucket_name,
                {"files": 0, "bytes": 0, "lines": 0, "code": 0, "comments": 0, "blanks": 0, "percent": 0.0},
            )
            bucket["files"] = int(bucket["files"]) + 1
            bucket["bytes"] = int(bucket["bytes"]) + size
            bucket["lines"] = int(bucket["lines"]) + f_lines
            bucket["code"] = int(bucket["code"]) + f_code
            bucket["comments"] = int(bucket["comments"]) + f_comments
            bucket["blanks"] = int(bucket["blanks"]) + f_blanks

    included_files_list.sort(key=lambda p: p.relative_to(root_path).as_posix())
    excluded_dir_stats.sort(key=lambda d: int(d["bytes"]), reverse=True)
    file_sizes_meta.sort(key=lambda item: int(item["bytes"]), reverse=True)

    total_lang_bytes = sum(int(stats["bytes"]) for stats in languages.values())
    for stats in languages.values():
        if code_lines > 0:
            stats["percent"] = round((int(stats["code"]) / code_lines) * 100.0, 1)
        elif total_lang_bytes > 0:
            stats["percent"] = round((int(stats["bytes"]) / total_lang_bytes) * 100.0, 1)
        else:
            stats["percent"] = 0.0

    sorted_langs = dict(
        sorted(
            languages.items(),
            key=lambda kv: (int(kv[1]["code"]), int(kv[1]["bytes"])),
            reverse=True,
        )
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
        total_lines=total_lines,
        code_lines=code_lines,
        comment_lines=comment_lines,
        blank_lines=blank_lines,
        binary_files=binary_files,
        minified_files=tuple(sorted(minified_files)),
        largest_files=file_sizes_meta[:5],
    )
    return report, included_files_list
