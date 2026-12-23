-- A plan's quote names the coin it was asked for and the margin it quotes for
-- every step's refund (`plans.rs`): a plan answers it only for that coin and
-- with that margin at every step. A quote that names neither is answered by
-- no plan; its holder asks for a quote again.
ALTER TABLE plan_quote ADD COLUMN coin BYTEA CHECK (length(coin) = 32);
ALTER TABLE plan_quote ADD COLUMN margin BIGINT CHECK (margin > 0);
