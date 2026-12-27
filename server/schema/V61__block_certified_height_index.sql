-- Covers highest certified block and certified-at-or-above probes when
-- post-activation explicit-finality blocks leave long runs of `certified = false`
-- rows at the top of `block`. A leading `certified` key lets PostgreSQL probe
-- `(certified = true)` directly instead of scanning backward on `block_height_key`.
CREATE INDEX IF NOT EXISTS block_by_certified_height
	ON block (certified, height DESC);

DO $$
DECLARE
	idx_def TEXT;
	is_ok BOOLEAN;
BEGIN
	SELECT pg_get_indexdef(i.indexrelid),
	       (i.indisvalid AND i.indisready AND i.indpred IS NULL AND t.relname = 'block')
	INTO idx_def, is_ok
	FROM pg_index i
	JOIN pg_class t ON t.oid = i.indrelid
	WHERE i.indexrelid = to_regclass('block_by_certified_height');
	IF NOT FOUND OR NOT is_ok OR idx_def NOT LIKE '%USING btree (certified, height DESC)%' THEN
		RAISE EXCEPTION 'V61 index block_by_certified_height missing, invalid, or mismatched: %', COALESCE(idx_def, '<missing>');
	END IF;
END $$;
