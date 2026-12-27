-- name: CreateSkill :exec
INSERT INTO apphost_skills (issuer, tenant, name, level, level_id, created_at)
VALUES (sqlc.arg(issuer), sqlc.arg(tenant), sqlc.arg(name), sqlc.arg(level), sqlc.arg(level_id), sqlc.arg(created_at))
ON CONFLICT (issuer, tenant, name) DO NOTHING;

-- name: CreateVersion :one
INSERT INTO apphost_skill_versions (
  issuer, tenant, name, hash, state, description, tags, tags_text,
  skill_md, blob_key, size_bytes, published_by, publisher_key_id, signature, published_at
) VALUES (
  sqlc.arg(issuer), sqlc.arg(tenant), sqlc.arg(name), sqlc.arg(hash), 'pending',
  sqlc.arg(description), sqlc.arg(tags), sqlc.arg(tags_text), sqlc.arg(skill_md),
  sqlc.arg(blob_key), sqlc.arg(size_bytes), sqlc.arg(published_by),
  sqlc.arg(publisher_key_id), sqlc.arg(signature), sqlc.arg(published_at)
)
ON CONFLICT (issuer, tenant, name, hash) DO NOTHING
RETURNING *;

-- name: GetVersion :one
SELECT * FROM apphost_skill_versions v
WHERE v.issuer = sqlc.arg(issuer)
  AND v.tenant = sqlc.arg(tenant)
  AND v.name = sqlc.arg(name)
  AND v.hash = sqlc.arg(hash);

-- name: ListVersions :many
SELECT * FROM apphost_skill_versions v
WHERE v.issuer = sqlc.arg(issuer)
  AND v.tenant = sqlc.arg(tenant)
  AND (sqlc.arg(list_name) = '' OR v.name = sqlc.arg(list_name))
ORDER BY v.name, v.hash;

-- name: ApproveVersion :one
UPDATE apphost_skill_versions v
SET state = 'approved',
    max_level = sqlc.arg(max_level),
    max_compartments = sqlc.arg(max_compartments),
    tools = sqlc.arg(tools),
    requires_local_model = sqlc.arg(requires_local_model),
    approved_by = sqlc.arg(by),
    approved_at = sqlc.arg(at),
    decided_by = sqlc.arg(by),
    decided_at = sqlc.arg(at)
WHERE v.issuer = sqlc.arg(issuer)
  AND v.tenant = sqlc.arg(tenant)
  AND v.name = sqlc.arg(name)
  AND v.hash = sqlc.arg(hash)
  AND v.state = 'pending'
RETURNING *;

-- name: RejectVersion :one
UPDATE apphost_skill_versions v
SET state = 'rejected', decided_by = sqlc.arg(by), decided_at = sqlc.arg(at)
WHERE v.issuer = sqlc.arg(issuer)
  AND v.tenant = sqlc.arg(tenant)
  AND v.name = sqlc.arg(name)
  AND v.hash = sqlc.arg(hash)
  AND v.state = 'pending'
RETURNING *;

-- name: RetireVersion :one
UPDATE apphost_skill_versions v
SET state = 'retired', decided_by = sqlc.arg(by), decided_at = sqlc.arg(at)
WHERE v.issuer = sqlc.arg(issuer)
  AND v.tenant = sqlc.arg(tenant)
  AND v.name = sqlc.arg(name)
  AND v.hash = sqlc.arg(hash)
  AND v.state = 'approved'
RETURNING *;
