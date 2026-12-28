-- name: InsertAdminAudit :exec
INSERT INTO apphost_admin_audit (
  issuer, tenant, at, admin, action, skill_name, skill_hash, key_id, seq, self_approve
) VALUES (
  sqlc.arg(issuer), sqlc.arg(tenant), sqlc.arg(at), sqlc.arg(admin), sqlc.arg(action),
  sqlc.arg(skill_name), sqlc.arg(skill_hash), sqlc.arg(key_id), sqlc.arg(seq), sqlc.arg(self_approve)
);

-- name: AdminAudit :many
SELECT * FROM apphost_admin_audit a
WHERE a.issuer = sqlc.arg(issuer)
ORDER BY a.at, a.id;

-- name: InsertDeliveryAudit :exec
INSERT INTO apphost_delivery_audit (
  issuer, at, deployment, tenant, sub, thread, mjti, jti, scope, method,
  skill_name, skill_hash, refs, hits, outcome
) VALUES (
  sqlc.arg(issuer), sqlc.arg(at), sqlc.arg(deployment), sqlc.arg(tenant), sqlc.arg(sub),
  sqlc.arg(thread), sqlc.arg(mjti), sqlc.arg(jti), sqlc.arg(scope), sqlc.arg(method),
  sqlc.arg(skill_name), sqlc.arg(skill_hash), sqlc.arg(refs), sqlc.arg(hits), sqlc.arg(outcome)
);

-- name: DeliveryAudits :many
SELECT * FROM apphost_delivery_audit a
WHERE a.issuer = sqlc.arg(issuer)
ORDER BY a.at, a.id;
