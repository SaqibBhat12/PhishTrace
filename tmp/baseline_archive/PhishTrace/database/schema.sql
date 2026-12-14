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
  collection_status TEXT NOT NULL DEFAULT 'observed'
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
  source_module TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS report_metadata (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  artifact_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  UNIQUE(investigation_id, artifact_path)
);
