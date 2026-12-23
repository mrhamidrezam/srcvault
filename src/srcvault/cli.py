"""Command-line interface for SrcVault."""

from __future__ import annotations

import argparse
import json
import sys

from srcvault.analyzer import analyze_project
from srcvault.archiver import create_backup, prune_backups, restore_archive, verify_archive
from srcvault.config import SUPPORTED_FORMATS
from srcvault.errors import SrcVaultError

VERSION = "0.2.0"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="srcvault",
        description="Zero-dependency gitignore-aware project analyzer, clean source archiver & DB backup engine.",
    )
    parser.add_argument("--version", "-v", action="version", version=f"srcvault {VERSION}")

    sub = parser.add_subparsers(dest="command", required=True)

    # analyze
    p_an = sub.add_parser("analyze", help="Analyze project stack, source size, excluded bloat, secrets, and DBs.")
    p_an.add_argument("path", nargs="?", default=".", help="Project root directory")
    p_an.add_argument("--include-secrets", action="store_true", help="Do not exclude .env/key files")
    p_an.add_argument("--no-default-ignores", action="store_true", help="Disable built-in bloat profile")
    p_an.add_argument("--no-gitignore", action="store_true", help="Ignore .gitignore rules")
    p_an.add_argument("--ignore", action="append", default=[], help="Additional gitignore pattern (repeatable)")
    p_an.add_argument("--json", action="store_true", help="Output analysis report as JSON")

    # backup
    p_bk = sub.add_parser("backup", help="Create a clean source archive with optional database dumps & manifest.")
    p_bk.add_argument("path", nargs="?", default=".", help="Project root directory")
    p_bk.add_argument("-o", "--output", default=None, help="Output archive file or destination directory")
    p_bk.add_argument("--format", choices=list(SUPPORTED_FORMATS), default=None, help="Archive format")
    p_bk.add_argument("--level", type=int, default=None, help="Compression level (0..9)")
    p_bk.add_argument("--with-sqlite", action="store_true", default=None, help="Hot-backup discovered SQLite DBs")
    p_bk.add_argument("--db", action="append", default=[], help="Database URI to dump (repeatable)")
    p_bk.add_argument("--include-secrets", action="store_true", default=None, help="Include .env/key files")
    p_bk.add_argument("--no-default-ignores", action="store_true", default=None, help="Disable built-in bloat rules")
    p_bk.add_argument("--no-gitignore", action="store_true", default=None, help="Ignore .gitignore rules")
    p_bk.add_argument("--ignore", action="append", default=[], help="Additional ignore pattern (repeatable)")
    p_bk.add_argument("--include", action="append", default=[], help="Force-include pattern (repeatable)")
    p_bk.add_argument("--reproducible", action="store_true", default=None, help="Deterministic SHA-256 archive")
    p_bk.add_argument("--dry-run", action="store_true", help="Preview without writing archive")
    p_bk.add_argument("--json", action="store_true", help="Output result as JSON")

    # verify
    p_vf = sub.add_parser("verify", help="Verify archive contents against embedded SHA-256 manifest.")
    p_vf.add_argument("archive", help="Path to backup archive (.zip, .tar.gz, .tar.bz2, .tar.xz)")
    p_vf.add_argument("--json", action="store_true", help="Output verification report as JSON")

    # restore
    p_rs = sub.add_parser("restore", help="Safely verify and restore a backup archive into a directory.")
    p_rs.add_argument("archive", help="Path to backup archive")
    p_rs.add_argument("destination", help="Target directory to extract into")
    p_rs.add_argument("--no-verify", action="store_true", help="Skip SHA-256 verification before extracting")
    p_rs.add_argument("--include-manifest", action="store_true", help="Keep srcvault-manifest.json after restore")
    p_rs.add_argument("--json", action="store_true", help="Output restore result as JSON")

    # prune
    p_pr = sub.add_parser("prune", help="Keep the newest N backups and delete older archives.")
    p_pr.add_argument("directory", help="Directory containing backup archives")
    p_pr.add_argument("--prefix", default="", help="Only prune archives starting with this prefix")
    p_pr.add_argument("--keep", type=int, default=7, help="Number of newest backups to retain")
    p_pr.add_argument("--dry-run", action="store_true", help="Preview deletions without removing files")
    p_pr.add_argument("--json", action="store_true", help="Output prune result as JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "analyze":
            report, _ = analyze_project(
                args.path,
                include_default_ignores=not args.no_default_ignores,
                exclude_secrets=not args.include_secrets,
                respect_gitignore=not args.no_gitignore,
                extra_ignores=tuple(args.ignore),
            )
            if args.json:
                print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
            else:
                print(report.format_summary())
            return 0

        if args.command == "backup":
            res = create_backup(
                args.path,
                args.output,
                format=args.format,
                compression_level=args.level,
                exclude_secrets=False if args.include_secrets else None,
                include_default_ignores=False if args.no_default_ignores else None,
                respect_gitignore=False if args.no_gitignore else None,
                extra_ignores=tuple(args.ignore),
                extra_includes=tuple(args.include),
                include_sqlite=True if args.with_sqlite else None,
                databases=tuple(args.db),
                reproducible=True if args.reproducible else None,
                dry_run=args.dry_run,
            )
            if args.json:
                print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
            else:
                tag = "[DRY-RUN] " if res.dry_run else ""
                print(f"{tag}Backup: {res.archive_path}")
                print(f"  Format : {res.format} (reproducible={res.reproducible})")
                print(f"  Files  : {res.included_files} included, {res.excluded_files} excluded ({res.saved_percent:.1f}% bloat skipped)")
                if not res.dry_run:
                    print(f"  Size   : {res.archive_size_bytes} bytes")
                    print(f"  SHA256 : {res.archive_sha256}")
                if res.databases_included:
                    print(f"  DBs    : {', '.join(res.databases_included)}")
            return 0

        if args.command == "verify":
            report = verify_archive(args.archive)
            if args.json:
                print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
            else:
                status = "OK" if report.valid else "FAILED"
                print(f"Verify [{status}]: {report.archive_path}")
                print(f"  Checked: {report.checked_files} files, {report.checked_databases} databases")
                if report.missing_entries:
                    print(f"  Missing: {', '.join(report.missing_entries)}")
                if report.corrupted_entries:
                    print(f"  Corrupt: {', '.join(report.corrupted_entries)}")
                if report.unexpected_entries:
                    print(f"  Extra  : {', '.join(report.unexpected_entries)}")
            return 0 if report.valid else 1

        if args.command == "restore":
            res = restore_archive(
                args.archive,
                args.destination,
                verify=not args.no_verify,
                include_manifest=args.include_manifest,
            )
            if args.json:
                print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
            else:
                print(f"Restored {res.restored_files} files -> {res.destination} (verified={res.verified})")
            return 0

        if args.command == "prune":
            res = prune_backups(args.directory, prefix=args.prefix, keep=args.keep, dry_run=args.dry_run)
            if args.json:
                print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
            else:
                mode = "[DRY-RUN] " if res.dry_run else ""
                print(f"{mode}Pruned {len(res.removed)} archives, kept {len(res.kept)} in {res.directory}")
            return 0

    except (SrcVaultError, NotADirectoryError, FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0
