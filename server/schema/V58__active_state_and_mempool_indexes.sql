-- Partial indexes for the active subsets of `participation`, `round`,
-- `script_sighting`, and `tree_sighting` that the passes and mempool pruning
-- scan repeatedly. Almost every row in those tables is terminal (`released`,
-- `void`, `final`, or confirmed in a `block`), so indexing only the active
-- states avoids scanning the full table on every pass.
--
-- Schema migrations run inside a transaction at server startup (like V45 and
-- V53), so `CONCURRENTLY` is disallowed by PostgreSQL; `IF NOT EXISTS` lets
-- operators with large historical tables pre-create these four indexes with
-- `CREATE INDEX CONCURRENTLY` before upgrading. The check below rejects any
-- pre-existing index left invalid by an interrupted concurrent build.
CREATE INDEX IF NOT EXISTS participation_active_state ON participation (state) WHERE state IN ('pending', 'issued');
CREATE INDEX IF NOT EXISTS round_open_state ON round (state) WHERE state <> 'final';
CREATE INDEX IF NOT EXISTS script_sighting_mempool ON script_sighting (txid) WHERE seen_in = 'mempool';
CREATE INDEX IF NOT EXISTS tree_sighting_mempool ON tree_sighting (txid) WHERE seen_in = 'mempool';

DO $$
DECLARE
	bad TEXT;
BEGIN
	SELECT string_agg(c.relname, ', ' ORDER BY c.relname) INTO bad
	FROM pg_index i
	JOIN pg_class c ON c.oid = i.indexrelid
	JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE n.nspname = 'public'
	  AND c.relname IN ('participation_active_state', 'round_open_state', 'script_sighting_mempool', 'tree_sighting_mempool')
	  AND (NOT i.indisvalid OR NOT i.indisready);
	IF bad IS NOT NULL THEN
		RAISE EXCEPTION 'V58 partial index(es) not valid/ready: % (drop and recreate before retrying migration)', bad;
	END IF;
END $$;
