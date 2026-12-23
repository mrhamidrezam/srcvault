"""SrcVault — Zero-dependency gitignore-aware project analyzer, clean source archiver & DB backup engine."""

from __future__ import annotations

from srcvault.analyzer import AnalysisReport, analyze_project
from srcvault.archiver import (
    MANIFEST_NAME,
    BackupResult,
    PruneResult,
    RestoreResult,
    VerificationReport,
    create_backup,
    prune_backups,
    restore_archive,
    verify_archive,
)
from srcvault.config import SUPPORTED_FORMATS, BackupConfig, load_config
from srcvault.databases import DatabaseDumpResult, DatabaseSpec, backup_sqlite, dump_database, parse_db_uri
from srcvault.errors import (
    ArchiveError,
    ConfigError,
    DatabaseBackupError,
    IntegrityError,
    SrcVaultError,
    UnsafePathError,
)
from srcvault.ignore import DEFAULT_BLOAT_PATTERNS, DEFAULT_SECRET_PATTERNS, IgnoreDecision, IgnoreEngine

__version__ = "0.2.0"

__all__ = [
    "DEFAULT_BLOAT_PATTERNS",
    "DEFAULT_SECRET_PATTERNS",
    "MANIFEST_NAME",
    "SUPPORTED_FORMATS",
    "AnalysisReport",
    "ArchiveError",
    "BackupConfig",
    "BackupResult",
    "ConfigError",
    "DatabaseBackupError",
    "DatabaseDumpResult",
    "DatabaseSpec",
    "IgnoreDecision",
    "IgnoreEngine",
    "IntegrityError",
    "PruneResult",
    "RestoreResult",
    "SrcVaultError",
    "UnsafePathError",
    "VerificationReport",
    "__version__",
    "analyze_project",
    "backup_sqlite",
    "create_backup",
    "dump_database",
    "load_config",
    "parse_db_uri",
    "prune_backups",
    "restore_archive",
    "verify_archive",
]
