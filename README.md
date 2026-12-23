# Asgard

**Digital Forensics & Software Integrity Analyzer** for Windows 10/11 and Linux.
Education and laboratory use. Results are technical observations; they become
forensic evidence only through a proper acquisition process and expert review.

**Kullanım kılavuzu (Türkçe):** [docs/KULLANIM_KILAVUZU.md](docs/KULLANIM_KILAVUZU.md)
explains every module with examples. Its PDF (`Asgard-Kullanim-Kilavuzu.pdf`) is on
the [Releases](https://github.com/Cydwrex/asgard/releases) page and inside the
packages; build it locally with `python packaging/build_guide.py`.

## Status

| Phase | Scope | State |
| --- | --- | --- |
| 1 | Architecture, schema, design system, roadmap | Done |
| 2 | Foundation: core, platform adapters, SQLite + audit chain | Done |
| 3 | File Integrity + Metadata modules | Done |
| 4 | GUI shell (PySide6) | Done |
| 5 | Evidence + reporting (PDF / JSON / CSV) | Done |
| 6 | Version comparison, PE, digital signatures | Done |
| 7 | YARA (optional) | Done |
| 8 | Hardening and packaging | Done |

Start the GUI with `asgard` (or `python -m asgard`). The sidebar holds the
Dashboard and the nine module and record pages; Settings (gear) and About sit
in the top-right corner.

The interface is available in **English and Turkish** (Settings > General >
Language; the window reloads in the new language when you save). Reports, the
command-line output and log files stay in English, as do technical messages
passed through from the analysis libraries (for example OS error texts).
YARA scanning needs the optional extra: `pip install -e ".[yara]"`; without it
the YARA page says so and everything else works.

## What phase 2 contains

- `asgard.core` - GUI-free models, enums, errors, chunked SHA-256/SHA-512
  hashing, a read-only tree walker, analysis sessions (UUID4), cancellation
  and progress primitives, and the `PlatformAdapter` protocol.
- `asgard.platform` - Linux and Windows adapters (metadata, owner, creation
  time, read-only open).
- `asgard.storage` - SQLite schema (12 tables), migrations, append-only
  hash-chained audit log, row hashes, sealed runs and a whole-database
  integrity verifier.

## What phase 3 adds

- `asgard.core.diff_engine` - classifies every path as Added, Modified,
  Deleted, Unchanged, Metadata Changed or Error. Unreadable entries and files
  under unlistable directories are Error, never Unchanged or Deleted.
  Platform-unsupported fields are skipped, not reported as changes.
- `asgard.modules.integrity` (A) - baseline scans and comparisons, manifest digest.
- `asgard.modules.metadata` (E) - MIME detection (content first, extension
  fallback, the method is recorded), timestamps, permissions, owner, notes.
  PE version/vendor info follows in phase 6.
- `asgard.services` - `IntegrityService.create_baseline / compare_with_baseline`
  and `MetadataService.analyze`. Every run is recorded, audited and sealed,
  also when cancelled or failed. A baseline is integrity-checked before use.

```python
from asgard.storage.database import Database
from asgard.services.integrity_service import IntegrityService

with Database("asgard.db") as db:
    svc = IntegrityService(db)
    base = svc.create_baseline("/lab/app", "before-update")
    # ... later ...
    result = svc.compare_with_baseline(base.run.run_id)
    print(result.counts)
```

## What phase 4 adds

- `asgard.gui` - PySide6 desktop shell (Fusion style + QSS; since 0.2.0 a navy and white theme,
  status colours checked for at least 4.5:1 contrast).
- Working pages: Dashboard, File Integrity (baseline + compare, colour-coded
  result filters, search, detail view), Metadata, History & Audit (run list,
  audit trail, whole-database integrity check) and Settings.
- Analyses run in a worker thread with progress, cancel and a single-job lock;
  every worker opens its own SQLite connection.
- `asgard.config.settings` - JSON settings file next to the database
  (platformdirs user data folder); invalid values fall back to defaults.
- System fonts are used (Inter / JetBrains Mono are not bundled).

## What phase 5 adds

- `asgard.modules.evidence` (C) - every evidence file is hashed before and
  after handling. Optional verified working copy: the source is streamed into
  a new read-only file (never overwriting) and the copy is hashed on its own.
  Result per file: Verified, Mismatch or Incomplete (an unreadable side is
  never reported as verified).
- `EvidenceService.acquire / reverify` - re-verification hashes the sources
  of an earlier evidence run again and compares them with the hashes recorded
  then, after integrity-checking that run. Every step is in the audit timeline.
- `asgard.reporting` - one format-independent report model; PDF (ReportLab),
  JSON (everything) and CSV (findings table, formula-safe, UTF-8 with BOM).
- `ReportService.export` - only sealed runs that pass their integrity check
  are reported. Each report contains the audit timeline, the environment,
  platform notes, the disclaimer and the chain head at generation time. The
  SHA-256 of every written file is stored in `reports` and in a
  `REPORT_EXPORTED` audit entry; `verify_file` detects later edits.
- GUI: Evidence Analysis and Reports pages are functional.

## What phase 6 adds

- PE analysis (`pefile`, same on Windows and Linux): machine, subsystem,
  EXE/DLL, linker time, sections with hash and entropy, imports, exports and
  VERSIONINFO. Metadata Analysis now shows version information of EXE/DLL files.
- `asgard.modules.version_compare` (B) - compares two version folders with
  the same rules as module A (content only by default, because two installs
  never share timestamps) and lists structural PE differences of modified
  EXE/DLL files. Stored as two sealed runs (old snapshot + comparison).
- `asgard.modules.signature` (D) - Asgard's own Authenticode verifier for
  embedded signatures (`cryptography` + `asn1crypto`, so it behaves the same on
  Windows and every Linux): PE image hash, PKCS #7 signer, certificate chain to
  Microsoft's roots (`mscerts`), code-signing EKU, RFC 3161 and legacy time
  stamps. Statuses: valid, not signed, modified after signing, untrusted,
  invalid, unsupported. It fails closed: nothing it cannot check is shown as
  valid. Signer, issuer, validity and verified time stamp are recorded.
  Optional in version comparisons (signature status changes are listed).
  CI compares its verdicts with the `signify` library on test and real files.
- Reports include PE tables, PE differences and signature results.
- Test fixtures in `tests/fixtures/pe` are built by `make_fixtures.sh`
  (mingw-w64, osslsigncode, self-signed test root, intermediate and time-stamp
  certificates; the test TSA key is committed on purpose).

## What phase 7 adds

- `asgard.modules.yara_scan` (F, optional) - YARA rules with `yara-python`
  (wheels for Windows and Linux): one `.yar`/`.yara` file or a folder of them,
  one namespace per file, `include` disabled so the recorded rule-set SHA-256
  covers every rule that ran. Files are opened read-only by Asgard and given
  to YARA as bytes. Per-file timeout (60 s) and size limit (256 MiB); files
  not scanned are listed with the reason.
- `YaraService` stores a sealed YARA run: file records plus `yara_matches`
  (rule, rule file, tags, meta and the first 20 matched strings with offsets),
  rule files and their hashes in the run parameters.
- YARA Scanner page (matches first, detail pane with meta and string offsets);
  the status bar shows whether YARA is available. Reports gain "YARA matches",
  "YARA rule files" and "Files not scanned" tables.
- Without `yara-python` the page and the status bar say "not installed"; no
  run is created and nothing is faked.

## What phase 8 adds

- `asgard --version` and `asgard --self-check`: a headless check that really
  runs hashing, a baseline and comparison with sealing and database
  verification, the signature verifier, PDF/JSON/CSV export, the bundled fonts,
  YARA (if installed) and the GUI (offscreen), in a temporary folder.
- Log file (`asgard.log`, rotating, 5 x 1 MB) in the per-user log folder.
  Unexpected errors are logged with their traceback and shown in a message
  box instead of closing the window silently.
- The database is verified in the background at start; the status bar shows
  the result and the Dashboard shows an error banner if it fails.
- Inter and JetBrains Mono (SIL OFL) are bundled and used by the GUI and PDF
  reports, so reports look the same on every machine. Harmless sample YARA
  rules ship in `asgard/resources/yara_rules`.
- Packaged builds with PyInstaller (`packaging/asgard.spec`): one folder for
  Windows (`asgard.exe` GUI and `asgard-cli.exe` console twin) and Linux. CI
  builds both, runs `--self-check` on the built program and keeps the archives
  as workflow artifacts for 14 days. Third-party licenses: `NOTICE.md`.

## What 0.4.0 adds

- `asgard.modules.risk` (G) - one level per file (low, medium, high, unknown) from
  signature, YARA and change results. Fixed, documented rules; every level lists its
  reasons. A failed or missing check gives "unknown", never "low". YARA rules can set
  their weight with `severity` or `score` metadata.
- Folder monitoring (H) - `MonitorService` checks folders against a recorded state at
  an interval while Asgard is open (also from the system tray). News is reported once;
  only checks with news store a sealed run.
- Optional online revocation check for signatures (OCSP, then CRL), off by default.
  Answers must be signed by the CA and current, anything else is "unknown".
- A run's signature, PE, YARA and risk rows are now also re-hashed before a report is
  made from it (before, only the whole-database check did that).
- Database schema version 2 (new tables only; existing databases are upgraded when
  opened). Older Asgard versions should not open an upgraded database.

### Packaged builds

Download from the [Releases](https://github.com/Cydwrex/asgard/releases) page:

| System | Installer | Archive (no install) |
|---|---|---|
| Windows 10/11 x64 | `asgard-setup-windows-x64.exe` (Inno Setup, per-user or all users) | `asgard-windows-x64.zip` |
| Ubuntu 24.04+ / Debian 13+ | `asgard-linux-amd64.deb` (`sudo apt install ./asgard-linux-amd64.deb`) | `asgard-linux-x86_64.tar.gz` |

The installers are built by `packaging/windows/asgard.iss` and
`packaging/linux/build_deb.sh`; CI installs each one, runs `--self-check` and
removes it again before a release is published. Check a copy with
`asgard-cli.exe --self-check` (Windows) or `asgard --self-check` (Linux).
The Windows build is not code-signed, so SmartScreen may warn on first start.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"          # Windows: .venv\Scripts\pip install -e ".[dev,windows]"
pytest                                      # unit + integration + GUI tests
ruff check . && ruff format --check .       # PEP 8 / lint
mypy                                        # strict type checking
lint-imports                                # layer contracts
```

Requires Python 3.12 or newer. On a headless Linux machine run the GUI tests
with `QT_QPA_PLATFORM=offscreen`; Qt needs `libegl1 libxkbcommon0
libfontconfig1 libgl1 libdbus-1-3`.

## Safety guarantees of the walker

- Files are only opened read-only (`O_NOATIME` on Linux when permitted).
- Symlinks and NTFS junctions are recorded, never followed.
- FIFOs, sockets and devices are recorded, never opened.
- Unreadable, locked, vanished or concurrently modified files are stored as
  `error` records with a code; they are never counted as successfully analysed.

## Known platform limitations

See [docs/platform-limitations.md](docs/platform-limitations.md).

## License

MIT, see [LICENSE](LICENSE).
