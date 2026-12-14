-- Version 3: retain the evidence hash-chain entries and their manifest separately
-- from result_json so an edited case snapshot can be checked against this log.
CREATE TABLE IF NOT EXISTS evidence_integrity_log (
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL,
  evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  evidence_sha256 TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  entry_sha256 TEXT NOT NULL,
  PRIMARY KEY(investigation_id, sequence),
  UNIQUE(investigation_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS evidence_integrity_manifests (
  investigation_id TEXT PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
  algorithm TEXT NOT NULL,
  entry_count INTEGER NOT NULL,
  head_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);
