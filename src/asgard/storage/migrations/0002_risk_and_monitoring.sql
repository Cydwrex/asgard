-- Asgard schema version 2: risk levels per file, and folder monitoring.

CREATE TABLE risk_results (
    id             INTEGER PRIMARY KEY,
    file_record_id INTEGER NOT NULL REFERENCES file_records(id),
    level          TEXT NOT NULL,
    factors_json   TEXT NOT NULL,                    -- JSON array: why this level
    row_hash       TEXT NOT NULL
);
CREATE TRIGGER risk_results_sealed_insert BEFORE INSERT ON risk_results
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = NEW.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER risk_results_sealed_update BEFORE UPDATE ON risk_results
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;
CREATE TRIGGER risk_results_sealed_delete BEFORE DELETE ON risk_results
WHEN (SELECT r.sealed_at FROM analysis_runs r JOIN file_records f ON f.run_id = r.id
      WHERE f.id = OLD.file_record_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'run is sealed'); END;

-- Settings and current state of monitored folders. Not evidence: these rows may
-- change and carry no row_hash. Every alert is a sealed run plus an audit entry.
CREATE TABLE monitors (
    id               INTEGER PRIMARY KEY,
    root_path        TEXT NOT NULL,
    baseline_run_id  TEXT NOT NULL REFERENCES analysis_runs(id),
    interval_minutes INTEGER NOT NULL CHECK (interval_minutes > 0),
    enabled          INTEGER NOT NULL,
    created_at       TEXT NOT NULL,
    last_checked_at  TEXT,
    last_status      TEXT,
    last_counts_json TEXT,
    last_diff_digest TEXT,
    last_run_id      TEXT REFERENCES analysis_runs(id)
);
