-- +goose Up
-- Keep this allowed outcome set synchronized with apphost/store.DeliveryOutcomes.
ALTER TABLE apphost_delivery_audit DROP CONSTRAINT apphost_delivery_audit_outcome_check;
ALTER TABLE apphost_delivery_audit ADD CONSTRAINT apphost_delivery_audit_outcome_check
  CHECK (outcome IN ('ok','invalid_argument','rate_limited','not_found','skill_stopped','internal','write_failed'));

-- +goose Down
ALTER TABLE apphost_delivery_audit DROP CONSTRAINT apphost_delivery_audit_outcome_check;
ALTER TABLE apphost_delivery_audit ADD CONSTRAINT apphost_delivery_audit_outcome_check
  CHECK (outcome IN ('ok','invalid_argument','rate_limited','not_found','skill_stopped','internal'));
