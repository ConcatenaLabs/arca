-- Covers live leaf lookups (such as live resting orders) without scanning
-- every historical spent/lost/expired leaf or full-scanning `resting_order`.
-- `IF NOT EXISTS` lets operators with large `leaf` tables pre-create the index
-- with `CREATE INDEX CONCURRENTLY` before upgrading (note `CREATE INDEX IF NOT
-- EXISTS` still acquires a brief `SHARE` lock when checking existence). The
-- catalog check below rejects any pre-existing index that is invalid, unready,
-- or structurally mismatched.
CREATE INDEX IF NOT EXISTS leaf_live
	ON leaf (leaf_id)
	WHERE state = 'live';

DO $$
DECLARE
	idx_def TEXT;
BEGIN
	IF NOT EXISTS (
		SELECT 1
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_am am ON am.oid = c.relam
		WHERE i.indexrelid = to_regclass('leaf_live')
		  AND i.indrelid = to_regclass('leaf')
		  AND i.indisvalid
		  AND i.indisready
		  AND NOT i.indisunique
		  AND am.amname = 'btree'
		  AND i.indnkeyatts = 1
		  AND i.indnatts = 1
		  AND i.indexprs IS NULL
		  AND pg_get_indexdef(i.indexrelid, 1, false) = 'leaf_id'
		  AND pg_get_expr(i.indpred, i.indrelid, false) = '(state = ''live''::leaf_state)'
	) THEN
		SELECT pg_get_indexdef(to_regclass('leaf_live')) INTO idx_def;
		RAISE EXCEPTION 'V62 index leaf_live missing, invalid, or mismatched: %', COALESCE(idx_def, '<missing>');
	END IF;
END $$;
