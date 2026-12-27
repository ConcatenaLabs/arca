-- Covers bounded wallet coin lookups (smallest issuer / coin selection >= need,
-- and largest-first balance coverage checks) without scanning every unspent coin.
CREATE INDEX wallet_coin_by_asset_value
	ON wallet_coin (asset, value, txid, vout)
	WHERE spent_by IS NULL AND found_in IS NOT NULL;
