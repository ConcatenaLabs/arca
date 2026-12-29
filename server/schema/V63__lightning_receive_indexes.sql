-- Covers active (`receives_in` for open/accepted, `receives_bound_to`) and
-- unresolved (`receives_unresolved`) Lightning receives without scanning every
-- historical settled or failed-back receive row.
-- `IF NOT EXISTS` lets operators with large `lightning_receive` tables
-- pre-create these indexes with `CREATE INDEX CONCURRENTLY` before upgrading
-- (note `CREATE INDEX IF NOT EXISTS` still acquires a `SHARE` lock on
-- `lightning_receive` for the migration transaction). The catalog checks below
-- reject any pre-existing index that is invalid, unready, or structurally
-- mismatched.
CREATE INDEX IF NOT EXISTS lightning_receive_active_state
	ON lightning_receive (state)
	WHERE state IN ('open', 'accepted');

CREATE INDEX IF NOT EXISTS lightning_receive_unresolved
	ON lightning_receive (created_at)
	WHERE (state = 'claimed' AND NOT settled) OR (state = 'cancelled' AND NOT failed_back);

DO $$
DECLARE
	idx_def TEXT;
BEGIN
	IF NOT EXISTS (
		SELECT 1
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_am am ON am.oid = c.relam
		JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
		JOIN pg_opclass oc ON oc.oid = i.indclass[0]
		WHERE i.indexrelid = to_regclass('lightning_receive_active_state')
		  AND i.indrelid = to_regclass('lightning_receive')
		  AND i.indisvalid
		  AND i.indisready
		  AND NOT i.indisunique
		  AND am.amname = 'btree'
		  AND i.indnkeyatts = 1
		  AND i.indnatts = 1
		  AND i.indexprs IS NULL
		  AND i.indoption[0] = 0
		  AND i.indcollation[0] = a.attcollation
		  AND oc.opcdefault
		  AND oc.opcmethod = c.relam
		  AND oc.opcintype = a.atttypid
		  AND pg_get_indexdef(i.indexrelid, 1, false) = 'state'
		  AND pg_get_expr(i.indpred, i.indrelid, false) = '(state = ANY (ARRAY[''open''::text, ''accepted''::text]))'
	) THEN
		SELECT pg_get_indexdef(to_regclass('lightning_receive_active_state')) INTO idx_def;
		RAISE EXCEPTION 'V63 index lightning_receive_active_state missing, invalid, or mismatched: %', COALESCE(idx_def, '<missing>');
	END IF;

	IF NOT EXISTS (
		SELECT 1
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_am am ON am.oid = c.relam
		JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
		JOIN pg_opclass oc ON oc.oid = i.indclass[0]
		WHERE i.indexrelid = to_regclass('lightning_receive_unresolved')
		  AND i.indrelid = to_regclass('lightning_receive')
		  AND i.indisvalid
		  AND i.indisready
		  AND NOT i.indisunique
		  AND am.amname = 'btree'
		  AND i.indnkeyatts = 1
		  AND i.indnatts = 1
		  AND i.indexprs IS NULL
		  AND i.indoption[0] = 0
		  AND i.indcollation[0] = a.attcollation
		  AND oc.opcdefault
		  AND oc.opcmethod = c.relam
		  AND oc.opcintype = a.atttypid
		  AND pg_get_indexdef(i.indexrelid, 1, false) = 'created_at'
		  AND pg_get_expr(i.indpred, i.indrelid, false) = '(((state = ''claimed''::text) AND (NOT settled)) OR ((state = ''cancelled''::text) AND (NOT failed_back)))'
	) THEN
		SELECT pg_get_indexdef(to_regclass('lightning_receive_unresolved')) INTO idx_def;
		RAISE EXCEPTION 'V63 index lightning_receive_unresolved missing, invalid, or mismatched: %', COALESCE(idx_def, '<missing>');
	END IF;
END $$;
