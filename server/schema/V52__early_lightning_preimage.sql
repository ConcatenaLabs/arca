-- A payment into the tree may hold a preimage posted while it is still
-- `accepted` (its participation pending or issued): claimed, settled and
-- served only once its participation is released, and cleared if cancelled.
DO $$
DECLARE
	c TEXT;
BEGIN
	FOR c IN
		SELECT conname
		FROM pg_constraint
		WHERE conrelid = 'lightning_receive'::regclass
		  AND contype = 'c'
		  AND pg_get_constraintdef(oid) LIKE '%claimed%'
		  AND pg_get_constraintdef(oid) LIKE '%preimage%'
	LOOP
		EXECUTE format('ALTER TABLE lightning_receive DROP CONSTRAINT %I', c);
	END LOOP;
END $$;

ALTER TABLE lightning_receive ADD CONSTRAINT lightning_receive_preimage_state_check
	CHECK ((state = 'claimed' AND preimage IS NOT NULL) OR state = 'accepted' OR (state IN ('open', 'cancelled') AND preimage IS NULL));
