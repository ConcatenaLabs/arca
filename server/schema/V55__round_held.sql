-- Persist whether a round is held unbroadcast until every participation in it
-- hands over its forfeits (including offboards-only rounds without a sweep).
ALTER TABLE round ADD COLUMN held BOOLEAN NOT NULL DEFAULT FALSE;
