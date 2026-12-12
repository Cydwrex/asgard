# Platform limitations

File-system metadata differs between operating systems. Asgard never fills a
missing value with a guess: unsupported fields are stored as `NULL` and listed
in the record's `unsupported` column.

| Field | Windows 10/11 | Linux | Notes |
| --- | --- | --- | --- |
| SHA-256 / SHA-512 | Yes | Yes | `hashlib`, 1 MiB chunks |
| Creation time (`birthtime_ns`) | Yes (`st_birthtime_ns`) | Partial | Linux: only via `statx` on file systems that record it (ext4, btrfs, xfs) |
| Modification time | Yes | Yes | Easy for users to change; not proof on its own |
| Access time | Unreliable | Unreliable | NTFS updates often disabled/delayed; Linux `relatime`/`noatime` |
| Inode change time (`ctime_ns`) | Not available | Yes | On Linux `ctime` is *not* creation time |
| Permissions | Read-only attribute only | Mode bits | Windows ACL comparison is out of scope for v1 |
| Owner | With pywin32 | Yes (`pwd`) | Without pywin32 marked unsupported |
| Group | Not available | Yes (`grp`) | |
| Symlinks | Recorded, not followed | Recorded, not followed | Junctions are treated like links |
| Locked files | May fail (`FILE_LOCKED`) | Rare | Volume Shadow Copy is out of scope for v1 |

## Read-only access

Asgard opens files read-only and writes nothing to the analysed tree. The
operating system may still update access times while reading. On Linux the
walker uses `O_NOATIME` when the kernel permits it (file owner or
`CAP_FOWNER`). For real evidence use a hardware write blocker, a read-only
mount (`mount -o ro`) or an image copy.

## Database integrity

Triggers stop accidental edits of the audit log and of sealed runs. A person
with full write access to the database file can remove the triggers and
rebuild the hash chain; such a rewrite is detected only by comparing with a
chain head (`seq` + `entry_hash`) saved outside the database, which every
report will contain.

## Evidence handling (phase 5)

- Evidence is hashed in place by default. Hashing reads the file, so the
  operating system may update its access time (see above); the before and
  after metadata snapshots are kept in the audit log so such a change is
  visible.
- Re-verification checks the original sources only, not working copies.
- A verified working copy is made read-only (`chmod 444` on Linux, read-only
  attribute on Windows); it does not copy ownership, ACLs or timestamps.

## Reports (phase 5)

- PDF reports use a Unicode TrueType font installed on the system (DejaVu or
  Liberation on Linux, Segoe UI / Arial and Consolas on Windows). If none is
  found, built-in fonts are used, characters outside Latin-1 are printed as
  `?` and the report says so; the JSON export always holds the exact values.
- PDF tables stop after 5,000 rows with a note; JSON and CSV contain every row.
- A report file's hash cannot be inside the file itself; it is kept in the
  database (`reports` table and audit log) and checked with "Verify file".

## PE analysis and signatures (phase 6)

- PE parsing (`pefile`) is pure Python and identical on Windows and Linux.
  Files over 512 MiB are reported, not parsed.
- Signatures are verified with `signify` against the Microsoft root list it
  ships (`mscerts`), not the operating system's certificate store. The
  optional Windows `WinVerifyTrust` check is not implemented.
- Only embedded signatures are checked: catalog-signed Windows system files
  show as "not signed". Certificate revocation (CRL/OCSP) is not checked.
- Linux: `signify` needs `oscrypto`, whose current PyPI release (1.3.0)
  cannot read OpenSSL version numbers with two-digit parts (for example
  3.0.13 on Ubuntu 24.04). There the Digital Signature page says it is
  unavailable and why; nothing is faked. It works on Windows and on Ubuntu
  26.04 (checked in CI).
- Version comparison compares content only by default; timestamps and
  owners of two installs differ by nature.

## Verification status (phase 2)

- Linux: all tests run and pass.
- Windows: the Windows adapter is unit-tested with simulated `stat` results;
  the full suite runs on `windows-latest` in CI. It has not yet been tried on
  a physical Windows 10/11 machine.
