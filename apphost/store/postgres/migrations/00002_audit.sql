-- +goose Up
CREATE TABLE apphost_admin_audit (
  id bigserial PRIMARY KEY,
  issuer text NOT NULL,
  tenant text NOT NULL DEFAULT '',
  at timestamptz NOT NULL,
  admin text NOT NULL,
  action text NOT NULL CHECK (action IN ('publish','approve','reject','retire','stop','resume','key_enroll','key_revoke')),
  skill_name text NOT NULL DEFAULT '',
  skill_hash text NOT NULL DEFAULT '',
  key_id text NOT NULL DEFAULT '',
  seq bigint
);
CREATE INDEX apphost_admin_audit_issuer_at ON apphost_admin_audit (issuer, at);

CREATE TABLE apphost_delivery_audit (
  id bigserial PRIMARY KEY,
  issuer text NOT NULL,
  at timestamptz NOT NULL,
  deployment text NOT NULL,
  tenant text NOT NULL,
  sub text NOT NULL,
  thread text NOT NULL,
  mjti text NOT NULL,
  jti text NOT NULL,
  scope text NOT NULL,
  method text NOT NULL,
  skill_name text NOT NULL DEFAULT '',
  skill_hash text NOT NULL DEFAULT '',
  refs int NOT NULL DEFAULT 0,
  hits int NOT NULL DEFAULT 0,
  outcome text NOT NULL CHECK (outcome IN ('ok','invalid_argument','rate_limited','not_found','skill_stopped','internal'))
);
CREATE INDEX apphost_delivery_audit_issuer_at ON apphost_delivery_audit (issuer, at);

-- +goose Down
DROP TABLE apphost_delivery_audit;
DROP TABLE apphost_admin_audit;
