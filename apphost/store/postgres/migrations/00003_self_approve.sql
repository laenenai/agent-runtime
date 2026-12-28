-- +goose Up
ALTER TABLE apphost_admin_audit ADD COLUMN self_approve boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE apphost_admin_audit DROP COLUMN self_approve;
