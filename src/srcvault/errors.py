"""Structured exception hierarchy for SrcVault."""

from __future__ import annotations


class SrcVaultError(RuntimeError):
    """Base exception for all SrcVault analysis, archive, database, and restore errors."""


class ConfigError(SrcVaultError):
    """Raised when ``srcvault.toml`` or CLI arguments are invalid."""


class ArchiveError(SrcVaultError):
    """Raised when creating, reading, or extracting an archive fails."""


class DatabaseBackupError(SrcVaultError):
    """Raised when parsing a database URI or executing a database dump fails."""


class IntegrityError(SrcVaultError):
    """Raised when SHA-256 manifest verification detects missing, extra, or corrupted files."""


class UnsafePathError(SrcVaultError):
    """Raised when an archive member attempts path traversal (Zip-Slip / Tar-Slip) or unsafe symlink escape."""
