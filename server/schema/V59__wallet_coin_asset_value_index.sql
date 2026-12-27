-- Covers bounded wallet coin lookups (smallest issuer / coin selection >= need,
-- and largest-first balance coverage checks) without scanning every unspent coin.
-- `IF NOT EXISTS` allows operators with large `wallet_coin` tables to pre-create
-- the index with `CREATE INDEX CONCURRENTLY` before upgrading; the check below
-- rejects any pre-existing index left invalid by an interrupted build.
CREATE INDEX IF NOT EXISTS wallet_coin_by_asset_value
	ON wallet_coin (asset, value, txid, vout)
	WHERE spent_by IS NULL AND found_in IS NOT NULL;

DO $$
DECLARE
	bad TEXT;
BEGIN
	SELECT c.relname INTO bad
	FROM pg_index i
	JOIN pg_class c ON c.oid = i.indexrelid
	JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE n.nspname = 'public'
	  AND c.relname = 'wallet_coin_by_asset_value'
	  AND (NOT i.indisvalid OR NOT i.indisready);
	IF bad IS NOT NULL THEN
		RAISE EXCEPTION 'V59 partial index not valid/ready: % (drop and recreate before retrying migration)', bad;
	END IF;
END $$;
