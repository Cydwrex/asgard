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

## Verification status (phase 2)

- Linux: all tests run and pass.
- Windows: the Windows adapter is unit-tested with simulated `stat` results;
  the full suite runs on `windows-latest` in CI. It has not yet been tried on
  a physical Windows 10/11 machine.
