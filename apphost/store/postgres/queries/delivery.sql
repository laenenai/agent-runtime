-- name: UsableVersions :many
WITH latest AS (
  SELECT DISTINCT ON (v.name) v.issuer, v.tenant, v.name, v.hash
  FROM apphost_skill_versions v
  WHERE v.issuer = sqlc.arg(issuer)
    AND (v.tenant = '' OR v.tenant = sqlc.arg(tenant))
    AND v.state = 'approved'
  ORDER BY v.name, v.approved_at DESC, v.hash DESC
)
SELECT v.* FROM apphost_skill_versions v
WHERE v.issuer = sqlc.arg(issuer)
  AND (v.tenant = '' OR v.tenant = sqlc.arg(tenant))
  AND EXISTS (
    SELECT 1 FROM latest l
    JOIN apphost_skills s ON s.issuer = l.issuer AND s.tenant = l.tenant AND s.name = l.name
    WHERE l.issuer = v.issuer AND l.tenant = v.tenant AND l.name = v.name AND l.hash = v.hash
      AND (s.level IN ('platform','org')
        OR (s.level = 'space' AND s.level_id = sqlc.arg(space) AND sqlc.arg(space) <> '')
        OR (s.level = 'personal' AND s.level_id = sqlc.arg(sub) AND sqlc.arg(sub) <> ''))
  )
  AND NOT EXISTS (
    SELECT 1 FROM apphost_stops t
    WHERE t.issuer = v.issuer AND t.tenant = v.tenant AND t.name = v.name AND t.action = 'stop'
      AND (t.hash = '' OR t.hash = v.hash)
      AND (t.space = '' OR t.space = sqlc.arg(space))
      AND (t.duration_seconds = 0 OR t.decided_at + make_interval(secs => t.duration_seconds) > sqlc.arg(now))
  )
  AND v.max_level >= sqlc.arg(run_level)
  AND v.max_compartments @> sqlc.arg(run_compartments)::text[]
  AND NOT (v.requires_local_model AND sqlc.arg(run_model) <> 1)
ORDER BY v.name;

-- name: SearchVersions :many
WITH params AS (
  SELECT replace(plainto_tsquery('simple', sqlc.arg(query))::text, '&', '|') AS q
)
SELECT v.issuer, v.tenant, v.name, v.hash, ts_rank_cd(v.search, p.q::tsquery) AS rank
FROM apphost_skill_versions v CROSS JOIN params p
WHERE p.q <> ''
  AND v.search @@ p.q::tsquery
  AND v.state = 'approved'
  AND v.issuer = sqlc.arg(issuer)
  AND (v.tenant = '' OR v.tenant = sqlc.arg(tenant));
