-- Persist the `retry_for` duration (in seconds) that a payment's `pay` call is
-- dispatched with, so a restart with a shorter configured `retry_seconds`
-- cannot declare an in-flight payment failed before its earlier `pay` stops
-- retrying. Nullable for rows recorded before this migration.
ALTER TABLE lightning_send
	ADD COLUMN retry_seconds INTEGER CHECK (retry_seconds IS NULL OR retry_seconds >= 0);
