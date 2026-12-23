"""Zero-dependency Git-wildmatch ignore engine with bloat and secret guard profiles."""

from __future__ import annotations

import pathlib
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

DEFAULT_BLOAT_PATTERNS: tuple[str, ...] = (
    ".git/",
    ".hg/",
    ".svn/",
    "node_modules/",
    ".pnpm-store/",
    ".yarn/cache/",
    ".venv/",
    "venv/",
    "env/",
    ".virtualenv/",
    "__pycache__/",
    "*.py[cod]",
    "*$py.class",
    "*.egg-info/",
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    ".tox/",
    ".nox/",
    "htmlcov/",
    ".coverage",
    "vendor/",
    "target/",
    ".next/",
    ".nuxt/",
    ".svelte-kit/",
    ".astro/",
    ".turbo/",
    "dist/",
    "build/",
    "out/",
    "coverage/",
    ".cache/",
    ".parcel-cache/",
    ".gradle/",
    ".idea/",
    ".vscode/",
    ".DS_Store",
    "Thumbs.db",
    "*.log",
    "*.tmp",
    "*.swp",
)

DEFAULT_SECRET_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.sample",
    "!.env.template",
    "!.env.dist",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "*credentials*.json",
    "*service-account*.json",
)


@dataclass(frozen=True, slots=True)
class IgnoreRule:
    """Single compiled gitignore-style pattern scoped to a base directory."""

    raw: str
    regex: re.Pattern[str]
    negated: bool
    dir_only: bool
    base_rel: str  # "" for root, or POSIX relative path like "packages/web"
    source: str  # "bloat" | "secret" | "gitignore" | "custom"


@dataclass(frozen=True, slots=True)
class IgnoreDecision:
    """Result of evaluating a relative POSIX path against the ignore engine."""

    ignored: bool
    reason: str | None = None
    matched_rule: str | None = None


def _glob_to_regex(pattern: str) -> str:
    """Translate a gitignore glob body into a Python regex pattern string."""
    out: list[str] = []
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]

        if ch == "\\":
            if i + 1 < n:
                out.append(re.escape(pattern[i + 1]))
                i += 2
            else:
                out.append(re.escape("\\"))
                i += 1
            continue

        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # "**/" matches zero or more directories
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
            continue

        if ch == "?":
            out.append("[^/]")
            i += 1
            continue

        if ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape("["))
                i += 1
            else:
                content = pattern[i + 1 : j]
                if content.startswith("!"):
                    content = "^" + content[1:]
                content = content.replace("\\", "\\\\")
                out.append(f"[{content}]")
                i = j + 1
            continue

        out.append(re.escape(ch))
        i += 1

    return "".join(out)


def compile_rule(raw_line: str, *, base_rel: str = "", source: str = "gitignore") -> IgnoreRule | None:
    """Compile a single line from a ``.gitignore``-compatible file into an ``IgnoreRule``."""
    line = raw_line.rstrip("\r\n")

    # Strip trailing unescaped spaces
    while line.endswith(" ") and not line.endswith("\\ "):
        line = line[:-1]

    if not line or line.startswith("#"):
        return None

    # Allow escaped leading # or !
    negated = False
    if line.startswith("\\#") or line.startswith("\\!"):
        line = line[1:]
    elif line.startswith("!"):
        negated = True
        line = line[1:]

    if not line:
        return None

    dir_only = False
    if line.endswith("/"):
        dir_only = True
        line = line[:-1]
        if not line:
            return None

    anchored = False
    if line.startswith("/"):
        anchored = True
        line = line[1:]
    elif "/" in line:
        anchored = True

    body_rx = _glob_to_regex(line)
    if anchored:
        full_rx = f"^{body_rx}(?:/.*)?$" if dir_only else f"^{body_rx}$"
    else:
        full_rx = f"^(?:.*/)?{body_rx}(?:/.*)?$" if dir_only else f"^(?:.*/)?{body_rx}$"

    return IgnoreRule(
        raw=raw_line.strip(),
        regex=re.compile(full_rx),
        negated=negated,
        dir_only=dir_only,
        base_rel=base_rel.strip("/"),
        source=source,
    )


def load_ignore_file(path: pathlib.Path, *, base_rel: str = "", source: str = "gitignore") -> list[IgnoreRule]:
    """Read and compile all valid rules from a ``.gitignore`` / ``.srcvaultignore`` file."""
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="ignore")
    rules: list[IgnoreRule] = []
    for line in text.splitlines():
        rule = compile_rule(line, base_rel=base_rel, source=source)
        if rule is not None:
            rules.append(rule)
    return rules


class IgnoreEngine:
    """Layered gitignore-compatible matcher combining bloat, secret, gitignore, and custom rules."""

    def __init__(
        self,
        root: pathlib.Path,
        *,
        include_default_ignores: bool = True,
        exclude_secrets: bool = True,
        extra_ignores: Sequence[str] = (),
        extra_includes: Sequence[str] = (),
        respect_gitignore: bool = True,
    ) -> None:
        self.root = root.resolve()
        self.respect_gitignore = respect_gitignore
        self._rules: list[IgnoreRule] = []
        self._loaded_dirs: set[str] = set()

        if include_default_ignores:
            for pat in DEFAULT_BLOAT_PATTERNS:
                rule = compile_rule(pat, source="bloat")
                if rule is not None:
                    self._rules.append(rule)

        if respect_gitignore:
            # Repository-local .git/info/exclude & root .gitignore
            self._rules.extend(load_ignore_file(self.root / ".git" / "info" / "exclude", source="gitignore"))
            self.load_directory_ignore_files("")

        self._rules.extend(load_ignore_file(self.root / ".srcvaultignore", source="custom"))

        if exclude_secrets:
            for pat in DEFAULT_SECRET_PATTERNS:
                rule = compile_rule(pat, source="secret")
                if rule is not None:
                    self._rules.append(rule)

        for pat in extra_ignores:
            rule = compile_rule(pat, source="custom")
            if rule is not None:
                self._rules.append(rule)

        for pat in extra_includes:
            clean = pat if pat.startswith("!") else f"!{pat}"
            rule = compile_rule(clean, source="custom")
            if rule is not None:
                self._rules.append(rule)

    def load_directory_ignore_files(self, dir_rel: str) -> None:
        """Lazily load nested ``.gitignore`` and ``.srcvaultignore`` files for ``dir_rel``."""
        norm = dir_rel.strip("/").replace("\\", "/")
        if norm in self._loaded_dirs:
            return
        self._loaded_dirs.add(norm)

        target_dir = self.root / norm if norm else self.root
        if self.respect_gitignore:
            self._rules.extend(load_ignore_file(target_dir / ".gitignore", base_rel=norm, source="gitignore"))
        if norm:
            self._rules.extend(load_ignore_file(target_dir / ".srcvaultignore", base_rel=norm, source="custom"))

    def evaluate(self, rel_posix: str, *, is_dir: bool = False) -> IgnoreDecision:
        """Evaluate whether ``rel_posix`` is ignored and return its matching rule metadata."""
        path = rel_posix.strip("/").replace("\\", "/")
        if not path:
            return IgnoreDecision(ignored=False)

        ignored = False
        reason: str | None = None
        matched_raw: str | None = None

        # Last matching rule wins (Git semantics)
        for rule in self._rules:
            if rule.base_rel:
                prefix = rule.base_rel + "/"
                if not path.startswith(prefix):
                    continue
                scoped = path[len(prefix) :]
            else:
                scoped = path

            if rule.dir_only:
                if is_dir:
                    hit = rule.regex.match(scoped) is not None
                else:
                    # Also match files inside an ignored directory
                    hit = rule.regex.match(scoped) is not None
            else:
                hit = rule.regex.match(scoped) is not None

            if hit:
                if rule.negated:
                    ignored = False
                    reason = None
                    matched_raw = rule.raw
                else:
                    ignored = True
                    reason = rule.source
                    matched_raw = rule.raw

        return IgnoreDecision(ignored=ignored, reason=reason, matched_rule=matched_raw)

    def add_rules(self, patterns: Iterable[str], *, source: str = "custom") -> None:
        for pat in patterns:
            rule = compile_rule(pat, source=source)
            if rule is not None:
                self._rules.append(rule)
