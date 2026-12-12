-- Asgard schema version 1.
-- All timestamps are UTC ISO 8601 text unless the column name ends in _ns
-- (file-system time in nanoseconds since the Unix epoch).
--
-- Integrity model:
--   * audit_log is append-only and hash-chained (see storage/audit.py).
--   * Result tables carry row_hash = SHA-256 of their canonical content.
--   * When a run is sealed (analysis_runs.sealed_at set), its rows can no
--     longer be inserted, updated or deleted, and the run row itself is frozen.
-- Triggers stop accidental changes; they are not a defence against someone
-- with full write access to the file (that is what the hash chain detects).

CREATE TABLE schema_meta (
    version      INTEGER PRIMARY KEY,
    applied_at   TEXT    NOT NULL,
    app_version  TEXT    NOT NULL
);

CREATE TABLE analysis_runs (
    id               TEXT PRIMARY KEY,               -- uuid4
    run_type         TEXT NOT NULL,
    status           TEXT NOT NULL,
    target_path      TEXT NOT NULL,
    hash_algorithms  TEXT NOT NULL,                  -- comma separated, e.g. "sha256,sha512"
    actor            TEXT NOT NULL,
    os_name          TEXT NOT NULL,
    os_version       TEXT NOT NULL,
    hostname         TEXT NOT NULL,
    app_version      TEXT NOT NULL,
    environment_json TEXT NOT NULL,
    parameters_json  TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    finished_at      TEXT,
    summary_json     TEXT,
    result_digest    TEXT,
    sealed_at        TEXT,
    CHECK (sealed_at IS NULL OR (finished_at IS NOT NULL AND result_digest IS NOT NULL))
);

CREATE TABLE baselines (
    id              INTEGER PRIMARY KEY,
    run_id          TEXT NOT NULL REFERENCES analysis_runs(id),
    name            TEXT NOT NULL,
    root_path       TEXT NOT NULL,
    algorithm       TEXT NOT NULL,
    file_count      INTEGER NOT NULL,
    manifest_digest TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    row_hash        TEXT NOT NULL,
    UNIQUE (run_id)
);

CREATE TABLE file_records (
    id             INTEGER PRIMARY KEY,
    run_id         TEXT NOT NULL REFERENCES analysis_runs(id),
    rel_path       TEXT NOT NULL,
    entry_type     TEXT NOT NULL,
    read_status    TEXT NOT NULL,
    size           INTEGER,
    sha256         TEXT,
    sha512         TEXT,
    mtime_ns       INTEGER,
    atime_ns       INTEGER,
    ctime_ns       INTEGER,
    birthtime_ns   INTEGER,
    mode           INTEGER,
    uid            INTEGER,
    gid            INTEGER,
    owner          TEXT,
    grp            TEXT,
    readonly       INTEGER,
    unsupported    TEXT,                             -- JSON array of field names
    symlink_target TEXT,
    mime_type      TEXT,
    error_code     TEXT,
    error_message  TEXT,
    row_hash       TEXT NOT NULL,
    UNIQUE (run_id, rel_path)
);
CREATE INDEX ix_file_records_run ON file_records(run_id);

CREATE TABLE change_items (
    id                  INTEGER PRIMARY KEY,
    run_id              TEXT NOT NULL REFERENCES analysis_runs(id),
    rel_path            TEXT NOT NULL,
    change_type         TEXT NOT NULL,
    old_record_id       INTEGER REFERENCES file_records(id),
    new_record_id       INTEGER REFERENCES file_records(id),
    changed_fields_json TEXT NOT NULL,
    row_hash            TEXT NOT NULL,
    UNIQUE (run_id, rel_path)
);
CREATE INDEX ix_change_items_run ON change_items(run_id);

CREATE TABLE version_comparisons (
    id           INTEGER PRIMARY KEY,
    run_id       TEXT NOT NULL REFERENCES analysis_runs(id),
    old_root     TEXT NOT NULL,
    new_root     TEXT NOT NULL,
    old_label    TEXT,
    new_label    TEXT,
    summary_json TEXT NOT NULL,
    row_hash     TEXT NOT NULL,
    UNIQUE (run_id)
);

CREATE TABLE pe_info (
    id                INTEGER PRIMARY KEY,
    file_record_id    INTEGER NOT NULL REFERENCES file_records(id),
    machine           TEXT,
    compile_ts        INTEGER,
    subsystem         TEXT,
    is_dll            INTEGER,
    sections_json     TEXT,
    imports_json      TEXT,
    exports_count     INTEGER,
    version_info_json TEXT,
    row_hash          TEXT NOT NULL
);

CREATE TABLE signature_results (
    id               INTEGER PRIMARY KEY,
    file_record_id   INTEGER NOT NULL REFERENCES file_records(id),
    status           TEXT NOT NULL,
    signer_subject   TEXT,
    issuer           TEXT,
    serial           TEXT,
    not_before       TEXT,
    not_after        TEXT,
    countersigned_at TEXT,
    method           TEXT NOT NULL,
    detail           TEXT,
    row_hash         TEXT NOT NULL
);

CREATE TABLE evidence_items (
    id               INTEGER PRIMARY KEY,
    run_id           TEXT NOT NULL REFERENCES analysis_runs(id),
    case_label       TEXT,
    source_path      TEXT NOT NULL,
    access_mode      TEXT NOT NULL,
    pre_sha256       TEXT,
    pre_sha512       TEXT,
    post_sha256      TEXT,
    post_sha512      TEXT,
    pre_at           TEXT,
    post_at          TEXT,
    integrity_status TEXT NOT NULL,
    row_hash         TEXT NOT NULL
);

CREATE TABLE yara_matches (
    id             INTEGER PRIMARY KEY,
    file_record_id INTEGER NOT NULL REFERENCES file_records(id),
    ruleset_sha256 TEXT NOT NULL,
    rule_name      TEXT NOT NULL,
    namespace      TEXT,
    tags           TEXT,
    meta_json      TEXT,
    row_hash       TEXT NOT NULL
);

CREATE TABLE reports (
    id           INTEGER PRIMARY KEY,
    run_id       TEXT NOT NULL REFERENCES analysis_runs(id),
    format       TEXT NOT NULL,
    file_path    TEXT NOT NULL,
    file_sha256  TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    audit_seq    INTEGER NOT NULL
);

CREATE TABLE audit_log (
    seq          INTEGER PRIMARY KEY,
    ts_utc       TEXT NOT NULL,
    run_id       TEXT,
    actor        TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL UNIQUE
);

-- ---------------------------------------------------------------- triggers

-- audit_log and reports: append-only.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER reports_no_update BEFORE UPDATE ON reports
BEGIN SELECT RAISE(ABORT, 'reports are append-only'); END;
CREATE TRIGGER reports_no_delete BEFORE DELETE ON reports
BEGIN SELECT RAISE(ABORT, 'reports are append-only'); END;

-- analysis_runs: frozen once sealed; never deleted while sealed.
CREATE TRIGGER analysis_runs_sealed_update BEFORE UPDATE ON analysis_runs
WHEN OLD.sealed_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER analysis_runs_sealed_delete BEFORE DELETE ON analysis_runs
WHEN OLD.sealed_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;

-- Result rows of a sealed run: no insert, update or delete.
CREATE TRIGGER baselines_sealed_insert BEFORE INSERT ON baselines
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = NEW.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER baselines_sealed_update BEFORE UPDATE ON baselines
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER baselines_sealed_delete BEFORE DELETE ON baselines
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER file_records_sealed_insert BEFORE INSERT ON file_records
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = NEW.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER file_records_sealed_update BEFORE UPDATE ON file_records
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER file_records_sealed_delete BEFORE DELETE ON file_records
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER change_items_sealed_insert BEFORE INSERT ON change_items
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = NEW.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER change_items_sealed_update BEFORE UPDATE ON change_items
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER change_items_sealed_delete BEFORE DELETE ON change_items
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER version_comparisons_sealed_insert BEFORE INSERT ON version_comparisons
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = NEW.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER version_comparisons_sealed_update BEFORE UPDATE ON version_comparisons
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER version_comparisons_sealed_delete BEFORE DELETE ON version_comparisons
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER evidence_items_sealed_insert BEFORE INSERT ON evidence_items
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = NEW.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER evidence_items_sealed_update BEFORE UPDATE ON evidence_items
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER evidence_items_sealed_delete BEFORE DELETE ON evidence_items
WHEN (SELECT sealed_at FROM analysis_runs WHERE id = OLD.run_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER pe_info_sealed_insert BEFORE INSERT ON pe_info
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = NEW.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER pe_info_sealed_update BEFORE UPDATE ON pe_info
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER pe_info_sealed_delete BEFORE DELETE ON pe_info
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER signature_results_sealed_insert BEFORE INSERT ON signature_results
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = NEW.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER signature_results_sealed_update BEFORE UPDATE ON signature_results
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER signature_results_sealed_delete BEFORE DELETE ON signature_results
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER yara_matches_sealed_insert BEFORE INSERT ON yara_matches
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = NEW.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER yara_matches_sealed_update BEFORE UPDATE ON yara_matches
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER yara_matches_sealed_delete BEFORE DELETE ON yara_matches
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
