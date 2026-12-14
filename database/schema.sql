PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY,
  original_url TEXT NOT NULL,
  normalized_url TEXT,
  final_url TEXT,
  status TEXT NOT NULL CHECK(status IN ('running','completed','partial','failed')),
  created_at TEXT NOT NULL,
  completed_at TEXT,
  risk_score INTEGER,
  risk_category TEXT,
  summary TEXT,
  result_json TEXT NOT NULL DEFAULT '{}',
  error TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  evidence_type TEXT NOT NULL,
  finding TEXT NOT NULL,
  source_module TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  severity TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  collection_status TEXT NOT NULL DEFAULT 'observed',
  collector TEXT NOT NULL DEFAULT 'legacy',
  source_info_json TEXT NOT NULL DEFAULT '{}',
  related_evidence_ids_json TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS redirect_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL,
  source_url TEXT NOT NULL,
  status_code INTEGER,
  destination_url TEXT,
  observed_at TEXT NOT NULL,
  outcome TEXT NOT NULL,
  UNIQUE(investigation_id, sequence)
);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  observation_type TEXT NOT NULL,
  subject TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  outcome TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS dns_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  hostname TEXT NOT NULL,
  record_type TEXT NOT NULL,
  records_json TEXT NOT NULL DEFAULT '[]',
  observed_at TEXT NOT NULL,
  outcome TEXT NOT NULL,
  error TEXT
);
CREATE TABLE IF NOT EXISTS certificate_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  hostname TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  verified INTEGER NOT NULL CHECK(verified IN (0,1)),
  outcome TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS webpage_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  finding_type TEXT NOT NULL,
  value TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS timeline_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  event_time TEXT NOT NULL,
  event_type TEXT NOT NULL,
  description TEXT NOT NULL,
  source_module TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  category TEXT NOT NULL DEFAULT 'uncategorized',
  severity TEXT NOT NULL DEFAULT 'info'
);
CREATE TABLE IF NOT EXISTS report_metadata (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  artifact_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  UNIQUE(investigation_id, artifact_path)
);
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
