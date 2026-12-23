<div align="center">

# 🗄️ SrcVault

**Zero-dependency gitignore-aware project analyzer, clean source archiver (`.zip` / `.tar.gz` / `.tar.xz`), database backup engine (SQLite, PostgreSQL, MySQL, MongoDB) & SHA-256 manifest verifier for Python 3.12+.**

[![Docs](https://img.shields.io/badge/docs-live%20site-10b981?style=flat-square&logo=githubpages&logoColor=white)](https://mrhamidrezam.github.io/srcvault/)
[![CI](https://github.com/mrhamidrezam/srcvault/actions/workflows/ci.yml/badge.svg)](https://github.com/mrhamidrezam/srcvault/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/srcvault?style=flat-square&color=0ea5e9)](https://pypi.org/project/srcvault/)
[![Python](https://img.shields.io/badge/python-%3E%3D3.12-3776ab?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-10b981?style=flat-square)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[Documentation](https://mrhamidrezam.github.io/srcvault/) • [Architecture](#-architecture) • [Quick Start](#-quick-start) • [Database Backups](#-database-backups) • [CLI Guide](#-cli-reference) • [Testing](#-testing)

</div>

---

## 💡 Why SrcVault?

Zipping a project folder manually grabs gigabytes of `node_modules/`, `.venv/`, `vendor/`, build caches, and `.env` secrets. Running `git archive` skips uncommitted work and databases.

**SrcVault** combines the best patterns from Git archiving, Repomix-style secret guards, and Spatie-style database backups into one **zero-dependency Python 3.12+** library and CLI:

- **GitHub-Standard Source Filtering**: Built-in Git wildmatch `.gitignore` engine (root & nested `.gitignore`, `.git/info/exclude`, `.srcvaultignore`, negation `!rules`), plus bloat profiles stripping `node_modules`, `.venv`, `vendor`, `target`, `.next`, `dist`, and caches.
- **Secret Guard (On by Default)**: Automatically excludes `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, SSH keys, and credential JSONs while preserving `.env.example` / `.env.sample` / `.env.template`.
- **Deep Project Analyzer (`tokei`/`scc`-Style)**: Detects stacks, per-language **Files / Lines / Code (SLOC) / Comments / Blanks / Share %**, binary files (null-byte sniff), minified JS/CSS bundles, top largest files, top excluded directories, bloat savings %, guarded secrets, SQLite DBs (via magic header `SQLite format 3`), and redacted DB engine hints.
- **Pluggable Database Backups**: Hot-backups live WAL-mode SQLite databases via stdlib `sqlite3.Connection.backup()`, plus `pg_dump`, `mysqldump`/`mariadb-dump`, and `mongodump` adapters (passwords passed via environment variables, never CLI argv).
- **SHA-256 Manifest, Safe Restore & Retention**: Embeds `srcvault-manifest.json`, verifies every file/DB digest, blocks Zip-Slip/Tar-Slip & symlink escapes on restore, supports reproducible deterministic archives, and prunes old backups cleanly.

---

## 🏗 Architecture

```mermaid
flowchart LR
    classDef stage fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc;
    classDef out fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#ecfdf5;

    Tree["Project Tree<br/>(.gitignore, srcvault.toml)"] --> Analyzer["IgnoreEngine & Analyzer<br/>(Bloat + Secret Guard)"]:::stage
    Analyzer --> Dbs["DB Backup Adapters<br/>(SQLite / PG / MySQL / Mongo)"]:::stage
    Analyzer --> Archiver["Archiver<br/>(.zip / .tar.gz / .bz2 / .xz)"]:::stage
    Dbs --> Archiver
    Archiver --> Vault["Sealed Backup +<br/>srcvault-manifest.json (SHA-256)"]:::out
    Vault --> Verify["verify_archive() /<br/>safe restore_archive()"]:::out
```

---

## 📦 Installation

```bash
pip install srcvault
```

Full interactive documentation & CLI/TOML builder: **[mrhamidrezam.github.io/srcvault](https://mrhamidrezam.github.io/srcvault/)**

---

## 🚀 Quick Start

```python
from srcvault import analyze_project, create_backup, prune_backups, restore_archive, verify_archive

# 1. Inspect project bloat, stacks, secrets, and SQLite DBs
report, _ = analyze_project(".")
print(report.format_summary())

# 2. Build a clean, deterministic ZIP backup with live SQLite hot-backups
backup = create_backup(
    ".",
    output="./backups/project.zip",
    format="zip",
    include_sqlite=True,
    reproducible=True,
)
print(f"Saved {backup.saved_percent:.1f}% bloat | SHA-256: {backup.archive_sha256}")

# 3. Verify integrity and safely restore
check = verify_archive(backup.archive_path)
assert check.valid
restore_archive(backup.archive_path, "./restored")

# 4. Retain newest 7 backups
prune_backups("./backups", prefix="project", keep=7)
```

---

## 🗄️ Database Backups

```bash
# Auto hot-backup every discovered SQLite database (WAL-safe)
srcvault backup . --with-sqlite -o ./backups/app.zip

# Include external PostgreSQL, MySQL/MariaDB, or MongoDB dumps
srcvault backup . \
  --db "postgresql://user:pass@localhost:5432/mydb" \
  --db "mysql://user:pass@localhost:3306/shop" \
  -o ./backups/full.tar.gz
```

---

## 🖥 CLI Reference

```bash
# Analyze stack, LOC/code/comment/blank table, bloat savings, secrets & DBs
srcvault analyze .
srcvault analyze . --json
```

Sample `srcvault analyze .` output:

```text
Project : srcvault (./srcvault)
Stacks  : Python
Source  : 26 files (141.8 KB) — 4,150 lines (3,461 code, 84 comments, 605 blanks)
Excluded: 86 files (356.5 KB) — 71.5% bloat skipped
Largest : src/srcvault/archiver.py (23.8 KB, 662 ln), src/srcvault/analyzer.py (23.8 KB, 697 ln), docs/index.html (18.0 KB, 334 ln)

Language            Files     Lines      Code  Comments   Blanks    Share
--------------------------------------------------------------------------
Python                 16     2,798     2,301        71      426    66.5%
CSS                     1       560       485         8       67    14.0%
HTML                    1       334       300         0       34     8.7%
JavaScript              1       146       130         5       11     3.8%
Markdown                1       142        99         0       43     2.9%
YAML                    2        72        58         0       14     1.7%
TOML                    1        63        57         0        6     1.6%
License                 1        21        17         0        4     0.5%
Other                   2        14        14         0        0     0.4%
--------------------------------------------------------------------------
Total                  26     4,150     3,461        84      605   100.0%
```

```bash
# Dry-run preview before creating an archive
srcvault backup . --dry-run

# Create a reproducible archive (.zip, .tar.gz, .tar.bz2, .tar.xz)
srcvault backup . --format tar.gz --level 9 --reproducible -o ./backups/src.tar.gz

# Verify SHA-256 manifest checksums
srcvault verify ./backups/src.tar.gz

# Safe restore (verifies checksums + blocks Zip-Slip/Tar-Slip)
srcvault restore ./backups/src.tar.gz ./restored

# Retention cleanup (keep newest 7 archives)
srcvault prune ./backups --prefix src --keep 7
```

---

## 🧪 Testing

```bash
pytest -v
python -m build
```

---

## 📄 License

MIT License © 2026 [Hamidreza Moghaddam Kohi](https://hamidrezamoghaddam.ir). See [LICENSE](LICENSE).
