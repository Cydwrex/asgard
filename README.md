# Asgard

**Digital Forensics & Software Integrity Analyzer** for Windows 10/11 and Linux.
Education and laboratory use. Results are technical observations; they become
forensic evidence only through a proper acquisition process and expert review.

## Status

| Phase | Scope | State |
| --- | --- | --- |
| 1 | Architecture, schema, design system, roadmap | Done |
| 2 | Foundation: core, platform adapters, SQLite + audit chain | **In review** |
| 3 | File Integrity + Metadata modules | Not started |
| 4 | GUI shell (PySide6) | Not started |
| 5 | Evidence + reporting (PDF / JSON / CSV) | Not started |
| 6 | Version comparison, PE, digital signatures | Not started |
| 7 | YARA (optional) | Not started |
| 8 | Hardening and packaging | Not started |

There is no GUI yet. Phase 2 provides the tested foundation the modules build on.

## What phase 2 contains

- `asgard.core` - GUI-free models, enums, errors, chunked SHA-256/SHA-512
  hashing, a read-only tree walker, analysis sessions (UUID4), cancellation
  and progress primitives, and the `PlatformAdapter` protocol.
- `asgard.platform` - Linux and Windows adapters (metadata, owner, creation
  time, read-only open).
- `asgard.storage` - SQLite schema (12 tables), migrations, append-only
  hash-chained audit log, row hashes, sealed runs and a whole-database
  integrity verifier.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"          # Windows: .venv\Scripts\pip install -e ".[dev,windows]"
pytest                                      # unit + integration tests
ruff check . && ruff format --check .       # PEP 8 / lint
mypy                                        # strict type checking
lint-imports                                # layer contracts
```

Requires Python 3.12 or newer.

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
