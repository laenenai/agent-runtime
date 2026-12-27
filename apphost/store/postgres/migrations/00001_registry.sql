-- +goose Up
CREATE TABLE apphost_skills (
  issuer text NOT NULL,
  tenant text NOT NULL DEFAULT '',
  name text NOT NULL,
  level text NOT NULL CHECK (level IN ('platform','org','space','personal')),
  level_id text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL,
  PRIMARY KEY (issuer, tenant, name)
);

CREATE TABLE apphost_skill_versions (
  issuer text NOT NULL,
  tenant text NOT NULL DEFAULT '',
  name text NOT NULL,
  hash text NOT NULL CHECK (hash ~ '^sha256:[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('pending','approved','rejected','retired')),
  description text NOT NULL,
  tags text[] NOT NULL DEFAULT '{}',
  tags_text text NOT NULL DEFAULT '',
  skill_md text NOT NULL,
  blob_key text NOT NULL,
  size_bytes bigint NOT NULL CHECK (size_bytes BETWEEN 1 AND 20971520),
  published_by text NOT NULL,
  publisher_key_id text NOT NULL,
  signature bytea NOT NULL CHECK (octet_length(signature) = 64),
  published_at timestamptz NOT NULL,
  max_level smallint CHECK (max_level BETWEEN 0 AND 3),
  max_compartments text[],
  tools text[],
  requires_local_model boolean,
  approved_by text,
  approved_at timestamptz,
  decided_by text,
  decided_at timestamptz,
  search tsvector GENERATED ALWAYS AS (
    setweight(to_tsvector('simple', name), 'A') ||
    setweight(to_tsvector('simple', description), 'B') ||
    setweight(to_tsvector('simple', tags_text), 'B') ||
    setweight(to_tsvector('simple', skill_md), 'C')) STORED,
  PRIMARY KEY (issuer, tenant, name, hash),
  FOREIGN KEY (issuer, tenant, name) REFERENCES apphost_skills (issuer, tenant, name),
  CHECK (state NOT IN ('approved','retired') OR (max_level IS NOT NULL AND max_compartments IS NOT NULL
         AND tools IS NOT NULL AND requires_local_model IS NOT NULL AND approved_at IS NOT NULL)),
  CHECK (state IN ('approved','retired') OR (max_level IS NULL AND tools IS NULL AND approved_at IS NULL))
);

CREATE INDEX apphost_versions_usable ON apphost_skill_versions (issuer, tenant, name, approved_at DESC) WHERE state = 'approved';
CREATE INDEX apphost_versions_search ON apphost_skill_versions USING gin (search) WHERE state = 'approved';

CREATE TABLE apphost_publisher_keys (
  issuer text NOT NULL,
  key_id text NOT NULL CHECK (key_id ~ '^pk_[0-9a-f]{32}$'),
  public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
  enrolled_by text NOT NULL,
  enrolled_at timestamptz NOT NULL,
  revoked_by text,
  revoked_at timestamptz,
  PRIMARY KEY (issuer, key_id)
);

CREATE TABLE apphost_stops (
  issuer text NOT NULL,
  tenant text NOT NULL DEFAULT '',
  name text NOT NULL,
  hash text NOT NULL DEFAULT '',
  space text NOT NULL DEFAULT '',
  seq bigint NOT NULL CHECK (seq > 0),
  action text NOT NULL CHECK (action IN ('stop','resume')),
  reason text NOT NULL DEFAULT '',
  decided_at timestamptz NOT NULL,
  duration_seconds bigint NOT NULL CHECK (duration_seconds BETWEEN 0 AND 2592000),
  decided_by text NOT NULL,
  PRIMARY KEY (issuer, tenant, name, hash, space)
);

-- +goose Down
DROP TABLE apphost_stops;
DROP TABLE apphost_publisher_keys;
DROP TABLE apphost_skill_versions;
DROP TABLE apphost_skills;
