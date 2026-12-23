"""Configuration loader for optional ``srcvault.toml`` project manifests."""

from __future__ import annotations

import pathlib
import tomllib
from dataclasses import dataclass, field

from srcvault.errors import ConfigError

SUPPORTED_FORMATS: tuple[str, ...] = ("zip", "tar.gz", "tar.bz2", "tar.xz")


@dataclass(frozen=True, slots=True)
class BackupConfig:
    """Typed backup configuration sourced from ``srcvault.toml`` or caller overrides."""

    format: str = "zip"
    compression_level: int = 6
    output: str | None = None
    include_default_ignores: bool = True
    respect_gitignore: bool = True
    exclude_secrets: bool = True
    reproducible: bool = False
    include_sqlite: bool = False
    extra_ignores: tuple[str, ...] = ()
    extra_includes: tuple[str, ...] = ()
    databases: tuple[str, ...] = ()
    retention_keep: int = 7
    metadata: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.format not in SUPPORTED_FORMATS:
            raise ConfigError(
                f"Unsupported archive format '{self.format}'. Expected one of: {', '.join(SUPPORTED_FORMATS)}."
            )
        if not (0 <= self.compression_level <= 9):
            raise ConfigError("compression_level must be between 0 and 9.")
        if self.retention_keep < 0:
            raise ConfigError("retention_keep must be non-negative.")


def load_config(project_root: pathlib.Path, config_path: pathlib.Path | None = None) -> BackupConfig:
    """Load ``srcvault.toml`` from ``project_root`` if present, otherwise return defaults."""
    target = config_path if config_path is not None else (project_root / "srcvault.toml")
    if not target.is_file():
        if config_path is not None:
            raise ConfigError(f"Config file not found: {config_path}")
        return BackupConfig()

    try:
        raw = tomllib.loads(target.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {target}: {exc}") from exc

    backup_sec = raw.get("backup", {}) if isinstance(raw.get("backup"), dict) else {}
    ignore_sec = raw.get("ignore", {}) if isinstance(raw.get("ignore"), dict) else {}
    db_sec = raw.get("databases", {}) if isinstance(raw.get("databases"), dict) else {}
    ret_sec = raw.get("retention", {}) if isinstance(raw.get("retention"), dict) else {}

    def _str_tuple(val: object) -> tuple[str, ...]:
        if isinstance(val, list):
            return tuple(str(x) for x in val)
        return ()

    return BackupConfig(
        format=str(backup_sec.get("format", "zip")),
        compression_level=int(backup_sec.get("compression_level", 6)),
        output=str(backup_sec["output"]) if backup_sec.get("output") is not None else None,
        include_default_ignores=bool(ignore_sec.get("default_bloat", True)),
        respect_gitignore=bool(ignore_sec.get("respect_gitignore", True)),
        exclude_secrets=bool(ignore_sec.get("exclude_secrets", True)),
        reproducible=bool(backup_sec.get("reproducible", False)),
        include_sqlite=bool(db_sec.get("include_sqlite", False)),
        extra_ignores=_str_tuple(ignore_sec.get("exclude", [])),
        extra_includes=_str_tuple(ignore_sec.get("include", [])),
        databases=_str_tuple(db_sec.get("uris", [])),
        retention_keep=int(ret_sec.get("keep", 7)),
    )
