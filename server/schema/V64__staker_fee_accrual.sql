-- Opt-in staker fee drip accruals from completed resting-order (`order-3` /
-- `order-2`) fills, flushed per asset into explicit `StakerFeeDrip` outputs
-- in rounds (`staker_fee_bps` / `staker_fee_drip_script`).
--
-- Each completed fill accrues at most one row, keyed idempotently by its
-- `transfer_id` (`order_fill.transfer_id`). Zero-atom accruals are omitted.
-- `pending`: waiting to be claimed by a round; `claimed`: reserved under
-- `claim_id` while a round builds, then bound to `round_txid` when recorded;
-- `flushed`: its round is final on the chain. A round build failure,
-- unbroadcast drop, or lost round releases its claimed rows back to `pending`.
CREATE TABLE staker_fee_accrual (
	transfer_id BYTEA PRIMARY KEY REFERENCES order_fill (transfer_id),
	asset       BYTEA NOT NULL CHECK (length(asset) = 32),
	amount      BIGINT NOT NULL CHECK (amount > 0),
	state       TEXT NOT NULL CHECK (state IN ('pending', 'claimed', 'flushed')),
	claim_id    BYTEA CHECK (claim_id IS NULL OR length(claim_id) = 32),
	round_txid  BYTEA CHECK (round_txid IS NULL OR length(round_txid) = 32),
	created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
	CHECK (
		(state = 'pending' AND claim_id IS NULL AND round_txid IS NULL)
		OR (state = 'claimed' AND claim_id IS NOT NULL)
		OR (state = 'flushed' AND claim_id IS NOT NULL AND round_txid IS NOT NULL)
	)
);
CREATE INDEX staker_fee_accrual_pending ON staker_fee_accrual (asset, created_at, transfer_id) WHERE state = 'pending';
CREATE INDEX staker_fee_accrual_claim ON staker_fee_accrual (claim_id) WHERE state = 'claimed';
CREATE INDEX staker_fee_accrual_round ON staker_fee_accrual (round_txid) WHERE round_txid IS NOT NULL;
