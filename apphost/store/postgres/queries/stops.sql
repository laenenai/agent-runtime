-- name: ApplyStop :one
INSERT INTO apphost_stops (
  issuer, tenant, name, hash, space, seq, action, reason,
  decided_at, duration_seconds, decided_by
) VALUES (
  sqlc.arg(issuer), sqlc.arg(tenant), sqlc.arg(name), sqlc.arg(hash), sqlc.arg(space),
  1, sqlc.arg(action), sqlc.arg(reason), sqlc.arg(decided_at),
  sqlc.arg(duration_seconds), sqlc.arg(decided_by)
)
ON CONFLICT (issuer, tenant, name, hash, space)
DO UPDATE SET
  seq = apphost_stops.seq + 1,
  action = EXCLUDED.action,
  reason = EXCLUDED.reason,
  decided_at = EXCLUDED.decided_at,
  duration_seconds = EXCLUDED.duration_seconds,
  decided_by = EXCLUDED.decided_by
RETURNING *;

-- name: StopsFor :many
SELECT * FROM apphost_stops s
WHERE s.issuer = sqlc.arg(issuer)
  AND s.tenant = sqlc.arg(tenant)
  AND s.name = sqlc.arg(name)
ORDER BY s.hash, s.space;
