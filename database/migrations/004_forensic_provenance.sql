-- Version 4 tables are additive; evidence and case snapshots are preserved.
CREATE TABLE IF NOT EXISTS artifact_metadata (
  artifact_id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  artifact_type TEXT NOT NULL,
  artifact_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS investigation_integrity_entries (
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL,
  record_type TEXT NOT NULL,
  record_id TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  entry_sha256 TEXT NOT NULL,
  PRIMARY KEY(investigation_id, sequence),
  UNIQUE(investigation_id, record_type, record_id)
);
CREATE TABLE IF NOT EXISTS investigation_integrity_manifests (
  investigation_id TEXT PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
  algorithm TEXT NOT NULL,
  entry_count INTEGER NOT NULL,
  head_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifact_investigation ON artifact_metadata(investigation_id);
CREATE INDEX IF NOT EXISTS idx_case_integrity_investigation ON investigation_integrity_entries(investigation_id);
