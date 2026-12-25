-- Supervised Lightning receives (`htlc-3`): the receiver's 20-byte P2WPKH
-- landing program, the landing allowance negotiated at invoice creation, and
-- the record formats its wallet reads (so rounds split `htlc-3` batches away
-- from older `landing-2`-only wallets).
ALTER TABLE lightning_receive
	ADD COLUMN landing BYTEA CHECK (landing IS NULL OR length(landing) = 20),
	ADD COLUMN landing_allowance BIGINT CHECK ((landing IS NULL) = (landing_allowance IS NULL) AND (landing_allowance IS NULL OR landing_allowance >= 0)),
	ADD COLUMN record_formats TEXT[] NOT NULL DEFAULT '{}';
