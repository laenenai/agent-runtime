-- name: EnrollPublisherKey :one
INSERT INTO apphost_publisher_keys (
  issuer, key_id, public_key, enrolled_by, enrolled_at, revoked_by, revoked_at
) VALUES (
  sqlc.arg(issuer), sqlc.arg(key_id), sqlc.arg(public_key),
  sqlc.arg(enrolled_by), sqlc.arg(enrolled_at), NULL, NULL
)
ON CONFLICT (issuer, key_id)
DO UPDATE SET public_key = EXCLUDED.public_key,
  enrolled_by = EXCLUDED.enrolled_by,
  enrolled_at = EXCLUDED.enrolled_at,
  revoked_by = NULL,
  revoked_at = NULL
RETURNING *;

-- name: RevokePublisherKey :one
UPDATE apphost_publisher_keys k
SET revoked_by = sqlc.arg(by), revoked_at = sqlc.arg(at)
WHERE k.issuer = sqlc.arg(issuer)
  AND k.key_id = sqlc.arg(key_id)
  AND k.revoked_at IS NULL
RETURNING *;

-- name: PublisherKey :one
SELECT * FROM apphost_publisher_keys k
WHERE k.issuer = sqlc.arg(issuer)
  AND k.key_id = sqlc.arg(key_id)
  AND k.revoked_at IS NULL;
