-- Covers pending and lost board lookups without scanning every credited board.
-- `IF NOT EXISTS` allows operators with large `board` tables to pre-create
-- the index with `CREATE INDEX CONCURRENTLY` before upgrading; the check below
-- rejects any pre-existing index left invalid by an interrupted build.
CREATE INDEX IF NOT EXISTS board_not_credited
	ON board (state, created_at)
	WHERE state <> 'credited';

DO $$
DECLARE
	bad TEXT;
BEGIN
	SELECT c.relname INTO bad
	FROM pg_index i
	JOIN pg_class c ON c.oid = i.indexrelid
	JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE n.nspname = 'public'
	  AND c.relname = 'board_not_credited'
	  AND (NOT i.indisvalid OR NOT i.indisready);
	IF bad IS NOT NULL THEN
		RAISE EXCEPTION 'V60 partial index not valid/ready: % (drop and recreate before retrying migration)', bad;
	END IF;
END $$;
