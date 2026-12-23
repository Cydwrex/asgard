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
- Signatures are verified by Asgard's own Authenticode code
  (`asgard.modules.signature.authenticode`). It uses `cryptography`, which
  bundles its own OpenSSL, so results do not depend on the Linux distribution
  or its OpenSSL version. Trust anchors are Microsoft's root list (`mscerts`),
  not the operating system's store. The optional Windows `WinVerifyTrust`
  check is not implemented.
- Checked: PE image hash, PKCS #7 structure (one signer), messageDigest and
  RSA (PKCS #1 v1.5) or ECDSA signature, SHA-1/256/384/512, chain to a trusted
  root with CA flags, code-signing EKU on the signer, validity at the verified
  time stamp (RFC 3161 or legacy countersignature) or at the current time.
- Not checked, reported instead of guessed: catalog signatures (catalog-signed Windows system files show as "not
  signed"); nested signatures beyond the first (counted in the detail);
  page hashes; per-root purpose limits in Microsoft's `authroot.stl`.
  RSA-PSS, MD5 and other algorithms show as "unsupported", never as valid.
- Certificate revocation is an option that is off by default because it contacts the
  certificate authority. Every certificate but the root is checked (OCSP, then CRL).
  Without a usable answer the signature stays "valid" and the detail says that
  revocation is unknown. Not covered: delta and indirect CRLs, LDAP addresses, and the
  time-stamping certificate. Authorities may drop entries of expired certificates; the
  detail says when that applies.
- A time stamp that does not verify is ignored (noted in the detail); the
  certificates must then be valid now.
- `signify` is a test-only dependency: CI compares our verdicts with it on
  Ubuntu 26.04 and Windows (fixtures plus real signed Windows/Python files).
  Locally on Ubuntu 24.04 that comparison is skipped because `signify`'s
  `oscrypto` cannot read OpenSSL 3.0.13; Asgard itself is unaffected.
- Version comparison compares content only by default; timestamps and
  owners of two installs differ by nature.

## YARA (phase 7)

- Optional: needs `yara-python` (`pip install "asgard[yara]"`). PyPI has
  wheels for Windows (win_amd64, win32) and Linux (manylinux); other systems
  build it from source. Without it the YARA page is disabled and says why.
- Rules must be UTF-8. `include` is refused, so a rule set is exactly the
  files that were selected; their SHA-256 values and the combined rule-set
  hash are stored with the run.
- Files over 256 MiB are not scanned, and a rule that runs longer than 60 s on
  one file stops with a TIMEOUT error for that file. Both are listed.
- Rules may use the YARA modules `pe`, `elf`, `math`, `hash` and `dotnet`;
  CI checks that the PyPI build has them on Windows and Linux. `cuckoo` and
  `magic` are not part of that build.
- A match is an observation ("this rule matched"), not a verdict.

## Packaged builds (phase 8)

- Builds are made on GitHub's `windows-latest` and `ubuntu-24.04` runners
  (x86-64 only). The Linux build needs glibc 2.39 or newer (Ubuntu 24.04,
  Debian 13, Fedora 40 and later; the CI log prints the build machine's
  version) plus the usual X11/Wayland, EGL and fontconfig libraries. Older
  distributions can install from source with pip instead.
- The Windows build is not code-signed (no certificate), so SmartScreen may
  warn. `asgard.exe` has no console; use `asgard-cli.exe` for `--version`
  and `--self-check`.
- No installer and no auto-update: the build is a folder to unpack. Settings,
  database and logs live in the per-user folders, not next to the program.
- Builds were verified in CI with `--self-check` (offscreen GUI). They have
  not been tried by hand on a physical Windows 10/11 machine.

## Folder monitoring

- Checks run only while Asgard runs (window or system tray); there is no system
  service. Overdue checks run after the next start.
- Asgard compares at intervals and does not listen to file-system events: a file that
  changes and changes back between two checks is not noticed.
- Every check reads and hashes the whole folder. Choose a longer interval for large
  folders.
- Notifications need a system tray (Windows, KDE, Xfce, GNOME with an extension).
  Without one, news appears inside the window only.

## Verification status (phase 2)

- Linux: all tests run and pass.
- Windows: the Windows adapter is unit-tested with simulated `stat` results;
  the full suite runs on `windows-latest` in CI. It has not yet been tried on
  a physical Windows 10/11 machine.
