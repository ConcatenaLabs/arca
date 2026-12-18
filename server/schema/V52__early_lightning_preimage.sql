-- A payment into the tree may hold a preimage posted while it is still
-- `accepted` (its participation pending or issued): moved into `preimage`
-- (and `state = 'claimed'`) only once its participation is released, and
-- cleared if cancelled.
ALTER TABLE lightning_receive
	ADD COLUMN early_preimage BYTEA
	CHECK (early_preimage IS NULL OR (octet_length(early_preimage) = 32 AND state = 'accepted'));
