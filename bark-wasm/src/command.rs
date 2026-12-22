//! The Bitcoin ark wallet's commands by name.
//!
//! Every command takes a JSON object and answers one, so a browser's worker and
//! a program linking the wallet natively drive it the same way. Amounts are
//! whole sats, as decimal strings or numbers; hashes and preimages are hex.
//!
//! The commands only call [bark::Wallet]: every amount, fee and refusal is the
//! wallet's or its server's.

use std::str::FromStr;

use anyhow::{anyhow, bail, Context};
use serde_json::{json, Value};

use bark::ark::bitcoin::{self, Amount, Network, Psbt};
use bark::ark::bitcoin::hex::FromHex;
use bark::ark::lightning::{Invoice, PaymentHash};
use bark::lightning_invoice::Bolt11Invoice;
use bark::actions::lightning::receive::LightningReceiveState;
use bark::actions::lightning::pay::LightningSendState;
use bark::{Config, Wallet, WalletSeed};

use crate::fee_limit::{within, FeeLimit, FeeRefusal};

/// The names [run] answers to.
pub const COMMANDS: &[&str] = &[
	"info", "balance", "address", "board_address", "board_psbt", "send", "send_fee",
	"pay", "pay_status", "pay_fee", "invoice", "receive_status", "receive_fee",
	"offboard", "offboard_fee", "refresh", "schedule_refreshes", "sync", "catch_up", "history",
	"coins", "exit_estimate", "exit_start", "exit_progress", "exit_claim", "exit_status", "exit_auto",
	"tower_plan",
];

/// The Bitcoin network a name stands for. Testnet4 is the network the
/// Sequentia testnet anchors to.
pub fn network(name: &str) -> anyhow::Result<Network> {
	Ok(match name {
		"bitcoin" | "mainnet" => Network::Bitcoin,
		"testnet4" => Network::Testnet4,
		"signet" => Network::Signet,
		"regtest" => Network::Regtest,
		other => bail!("unknown Bitcoin network '{}'", other),
	})
}

/// The wallet's seed from the page's phrase: one phrase holds the page's own
/// Bitcoin keys and, under Bark's own path, this wallet's.
pub fn seed(network: Network, mnemonic: &str) -> anyhow::Result<WalletSeed> {
	let m = bark::bip39::Mnemonic::from_str(mnemonic.trim()).context("the phrase is not a valid mnemonic")?;
	Ok(WalletSeed::new_from_mnemonic(network, &m))
}

/// The wallet's configuration: its ark server and an Esplora chain source.
///
/// The wallet's daemon refreshes no coin by itself
/// ([Config::daemon_maintenance_refresh]): it would join the server's rounds for
/// whatever fee the server asks, with the coins a watchtower covers among them.
/// A coin is refreshed only by `refresh` and `schedule_refreshes`, when the
/// program asks, within the `fee_limit` it gives and leaving out the coins it
/// names. Everything else the daemon does stays on: it claims Lightning
/// payments, takes in the mailbox, syncs, carries the rounds those commands
/// joined forward and moves exits on.
pub fn config(network: Network, server: &str, esplora: &str) -> Config {
	let mut c = Config::network_default(network);
	c.server_address = server.to_owned();
	c.esplora_address = Some(esplora.to_owned());
	c.daemon_maintenance_refresh = false;
	c
}

fn sats_arg(args: &Value, key: &str) -> anyhow::Result<Amount> {
	let v = args.get(key).ok_or_else(|| anyhow!("'{}' is missing", key))?;
	let n = match v {
		Value::String(s) => s.trim().parse::<u64>().map_err(|_| anyhow!("'{}' is not a whole number of sats", key))?,
		Value::Number(n) => n.as_u64().ok_or_else(|| anyhow!("'{}' is not a whole number of sats", key))?,
		_ => bail!("'{}' is not a whole number of sats", key),
	};
	Ok(Amount::from_sat(n))
}

fn str_arg<'a>(args: &'a Value, key: &str) -> anyhow::Result<&'a str> {
	args.get(key).and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty())
		.ok_or_else(|| anyhow!("'{}' is missing", key))
}

fn bool_arg(args: &Value, key: &str) -> bool {
	args.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn sat(a: Amount) -> String { a.to_sat().to_string() }

fn hash_arg(args: &Value) -> anyhow::Result<PaymentHash> {
	PaymentHash::from_str(str_arg(args, "hash")?).map_err(|_| anyhow!("'hash' is not a payment hash"))
}

/// The optional `description_hash`: the SHA-256 an invoice commits to, as 64
/// hex characters in the order the hash is computed.
fn description_hash_arg(args: &Value) -> anyhow::Result<Option<bitcoin::hashes::sha256::Hash>> {
	let Some(v) = args.get("description_hash").filter(|v| !v.is_null()) else { return Ok(None) };
	let s = v.as_str().ok_or_else(|| anyhow!("'description_hash' is not a string"))?;
	let bytes = <[u8; 32]>::from_hex(s)
		.map_err(|_| anyhow!("'description_hash' is not 64 hex characters"))?;
	Ok(Some(<bitcoin::hashes::sha256::Hash as bitcoin::hashes::Hash>::from_byte_array(bytes)))
}

fn btc_address(wallet_net: Network, s: &str) -> anyhow::Result<bitcoin::Address> {
	let a = bitcoin::Address::from_str(s).context("not a Bitcoin address")?;
	a.require_network(wallet_net).context("the address is for another Bitcoin network")
}

/// The longest a Lightning route out of the ark may take, in blocks: the server
/// pays with at most its HTLC-send delta less its own margin.
///
/// The lock on the wallet's own Ark HTLC coins is `htlc_send_expiry_delta`.
fn max_route_delay(htlc_send_expiry_delta: u16, htlc_expiry_delta: u16) -> u32 {
	(htlc_send_expiry_delta as u32).saturating_sub(htlc_expiry_delta as u32)
}

/// The lock fields `info` and `pay_fee` both answer.
///
/// `htlc_send_expiry_delta` is how long the wallet's own Ark HTLC coins stay
/// locked. `htlc_expiry_delta` is the server's margin under that lock.
/// `max_route_delay` stays, for callers that already read it.
fn lightning_lock_fields(htlc_send_expiry_delta: u16, htlc_expiry_delta: u16) -> serde_json::Map<String, Value> {
	let mut locks = serde_json::Map::new();
	locks.insert("htlc_send_expiry_delta".to_owned(), json!(htlc_send_expiry_delta));
	locks.insert("htlc_expiry_delta".to_owned(), json!(htlc_expiry_delta));
	locks.insert(
		"max_route_delay".to_owned(),
		json!(max_route_delay(htlc_send_expiry_delta, htlc_expiry_delta)),
	);
	locks
}

/// `body` plus the lock fields [`lightning_lock_fields`] names. `info` and
/// `pay_fee` answer through this, so those fields have one definition.
fn with_lightning_locks(body: Value, htlc_send_expiry_delta: u16, htlc_expiry_delta: u16) -> Value {
	let Value::Object(mut map) = body else { return body };
	map.extend(lightning_lock_fields(htlc_send_expiry_delta, htlc_expiry_delta));
	Value::Object(map)
}

/// A positive whole number, from a JSON number or a digit string. Zero, a
/// fraction, a negative and anything else are not one.
pub(crate) fn positive_whole(v: &Value) -> Option<u64> {
	match v {
		Value::Number(n) => n.as_u64().filter(|n| *n > 0),
		Value::String(s) => {
			let t = s.trim();
			if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
				return None;
			}
			t.parse::<u64>().ok().filter(|n| *n > 0)
		},
		_ => None,
	}
}

/// `max_send_expiry` when the caller set one.
///
/// Absent is no cap. Present must be a positive whole number of blocks.
fn max_send_expiry_arg(args: &Value) -> anyhow::Result<Option<u64>> {
	match args.get("max_send_expiry") {
		None => Ok(None),
		Some(v) => positive_whole(v)
			.map(Some)
			.ok_or_else(|| anyhow!("'max_send_expiry' is not a positive whole number of blocks")),
	}
}

/// Whether paying may go ahead under a cap on the wallet's own lock.
///
/// `htlc_send_expiry_delta` is how long the wallet's own Ark HTLC coins stay
/// locked, in blocks. Equal to `max` is allowed. Longer is refused.
fn allow_send_expiry(htlc_send_expiry_delta: u16, max: u64) -> anyhow::Result<()> {
	if (htlc_send_expiry_delta as u64) > max {
		bail!(
			"refused: the wallet's own Ark HTLC coins would stay locked for {} blocks, more than the {} allowed",
			htlc_send_expiry_delta, max,
		);
	}
	Ok(())
}

/// Parse and validate `pay` arguments before querying any prior send state.
fn parse_pay_args(args: &Value) -> anyhow::Result<(Bolt11Invoice, Option<u64>)> {
	let s = str_arg(args, "invoice")?;
	let inv = Bolt11Invoice::from_str(s).map_err(|e| anyhow!("the invoice does not decode: {}", e))?;
	let max_send_expiry = max_send_expiry_arg(args)?;
	Ok((inv, max_send_expiry))
}

fn send_state(st: LightningSendState) -> Value {
	match st {
		LightningSendState::Paid(p) => json!({ "state": "complete", "preimage": p.preimage.to_string() }),
		LightningSendState::InProgress(s) => json!({ "state": "pending", "fee": sat(s.fee), "amount": sat(s.payment_amount) }),
		LightningSendState::Unknown => json!({ "state": "none" }),
	}
}

fn receive_state(st: LightningReceiveState) -> Value {
	match st {
		LightningReceiveState::Settled(r) => json!({
			"state": "paid", "preimage": r.preimage.to_string(), "amount": sat(r.amount),
		}),
		LightningReceiveState::InProgress(r) => json!({
			"state": "waiting", "invoice": r.invoice.to_string(),
		}),
	}
}

/// Whether a renewal's outcome says the server refused the wallet, or `None`
/// when it says nothing of the server: the caller's own [FeeLimit] refused,
/// before the server was asked for anything.
fn server_refused<T>(outcome: &anyhow::Result<T>) -> Option<bool> {
	match outcome {
		Err(e) if e.downcast_ref::<FeeRefusal>().is_some() => None,
		outcome => Some(outcome.is_err()),
	}
}

/// Notes what a renewal's outcome says of the server ([crate::exit::note_server]),
/// leaving what it last did to stand when the outcome says nothing of it.
fn note_renewal<T>(wallet: &Wallet, outcome: &anyhow::Result<T>) {
	if let Some(refused) = server_refused(outcome) {
		crate::exit::note_server(wallet, refused);
	}
}

/// The boards the phrase's own Bitcoin account funded that no wallet of the
/// phrase registered, found on the chain and taken in
/// ([bark::Wallet::recover_boards]): each one's `funding` (outpoint),
/// `amount`, `vtxo` and `outcome`; or `{"error"}`. Part of `catch_up`.
pub async fn boards_on_chain(wallet: &Wallet) -> Value {
	let txs = match crate::exit::funding_transactions(wallet).await {
		Ok(txs) => txs,
		Err(e) => return json!({ "error": format!("{:#}", e) }),
	};
	match wallet.recover_boards(txs).await {
		Ok(found) => json!(found.iter().map(|b| json!({
			"funding": b.funding.to_string(),
			"amount": sat(b.amount),
			"vtxo": b.vtxo.map(|v| v.to_string()),
			"outcome": b.outcome,
		})).collect::<Vec<_>>()),
		Err(e) => json!({ "error": format!("{:#}", e) }),
	}
}

/// Runs one command on an open wallet.
pub async fn run(wallet: &Wallet, cmd: &str, args: &Value) -> anyhow::Result<Value> {
	match cmd {
		"info" => {
			let info = wallet.require_ark_info().await?;
			Ok(with_lightning_locks(json!({
				"network": info.network.to_string(),
				"server_pubkey": info.server_pubkey.to_string(),
				"min_board_sat": sat(info.min_board_amount),
				"max_vtxo_sat": info.max_vtxo_amount.map(sat),
				"required_board_confirmations": info.required_board_confirmations,
				"vtxo_lifetime": info.vtxo_lifetime,
				"vtxo_exit_delta": info.vtxo_exit_delta,
			}), info.htlc_send_expiry_delta, info.htlc_expiry_delta))
		},
		"balance" => {
			let b = wallet.balance().await?;
			let pending_exit = b.pending_exit.unwrap_or(Amount::ZERO);
			let total = b.spendable + b.pending_lightning_send + b.claimable_lightning_receive
				+ b.pending_in_round + b.pending_board + pending_exit;
			Ok(json!({
				"spendable": sat(b.spendable),
				"pending_lightning_send": sat(b.pending_lightning_send),
				"claimable_lightning_receive": sat(b.claimable_lightning_receive),
				"pending_in_round": sat(b.pending_in_round),
				"pending_board": sat(b.pending_board),
				"pending_exit": sat(pending_exit),
				"total": sat(total),
			}))
		},
		"address" => Ok(json!({ "address": wallet.new_address().await?.to_string() })),
		// The address a board's funding pays, under a fresh key of the wallet's.
		// The funding transaction is built and signed by whoever holds the coins;
		// `board_psbt` then takes it with the same key index and expiry.
		"board_address" => {
			let (key, index) = wallet.derive_store_next_keypair().await?;
			let (address, expiry_height) = wallet.board_funding_address(&key).await?;
			let info = wallet.require_ark_info().await?;
			let fee = match args.get("sats") {
				Some(_) => Some(info.fees.board.calculate(sats_arg(args, "sats")?).context("fee overflowed")?),
				None => None,
			};
			Ok(json!({
				"address": address.to_string(), "key_index": index, "expiry_height": expiry_height,
				"min_sat": sat(info.min_board_amount), "max_sat": info.max_vtxo_amount.map(sat),
				"fee": fee.map(sat),
			}))
		},
		// A funding PSBT that pays the board address (hex). Unsigned, the wallet
		// waits for the transaction to appear on the chain; finalised, it
		// broadcasts it itself. Either way the server cosigns first.
		"board_psbt" => {
			let raw = Vec::<u8>::from_hex(str_arg(args, "psbt")?).context("the PSBT is not hex")?;
			let psbt = Psbt::deserialize(&raw).context("the PSBT does not decode")?;
			let index = args.get("key_index").and_then(|v| v.as_u64()).context("'key_index' is missing")? as u32;
			let expiry = args.get("expiry_height").and_then(|v| v.as_u64()).context("'expiry_height' is missing")? as u32;
			let key = wallet.peek_keypair(index).await?;
			let b = wallet.board_psbt(psbt, key, expiry).await?;
			Ok(json!({
				"funding_txid": b.funding_tx.compute_txid().to_string(),
				"amount": sat(b.amount),
				"vtxos": b.vtxos.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
			}))
		},
		"send" => {
			let dest = bark::ark::Address::from_str(str_arg(args, "address")?).context("not an Ark address")?;
			let amount = sats_arg(args, "sats")?;
			wallet.validate_arkoor_address(&dest).await.map_err(|e| anyhow!("{}", e))?;
			let fee = wallet.estimate_arkoor_payment_fee(amount).await?.fee;
			wallet.send_arkoor_payment(&dest, amount).await?;
			Ok(json!({ "sent": sat(amount), "fee": sat(fee) }))
		},
		"send_fee" => {
			let e = wallet.estimate_arkoor_payment_fee(sats_arg(args, "sats")?).await?;
			Ok(json!({ "fee": sat(e.fee), "gross": sat(e.gross_amount) }))
		},
		// Pays a BOLT11 invoice, refused before anything moves when the fee would be
		// more than `max_fee_sats`, the route's lock could run past `max_delay`,
		// or the wallet's own Ark HTLC coins would stay locked past `max_send_expiry`.
		"pay" => {
			let (inv, max_send_expiry) = parse_pay_args(args)?;
			let hash = PaymentHash::from(&inv);
			match wallet.lightning_send_state(hash).await? {
				LightningSendState::Unknown => {},
				st => return Ok(send_state(st)),
			}
			let amount = Amount::from_sat(inv.amount_milli_satoshis().context("the invoice names no amount")?.div_ceil(1000));
			let info = wallet.require_ark_info().await?;
			if let Some(max) = args.get("max_delay").and_then(|v| v.as_u64()) {
				let delay = max_route_delay(info.htlc_send_expiry_delta, info.htlc_expiry_delta);
				if (delay as u64) > max {
					bail!("refused: a payment from the ark may lock for {} blocks, more than the {} allowed",
						delay, max);
				}
			}
			// The wallet's own Ark HTLC coins stay locked for `htlc_send_expiry_delta`
			// blocks. Refuse that before the payment is made.
			if let Some(max) = max_send_expiry {
				allow_send_expiry(info.htlc_send_expiry_delta, max)?;
			}
			let fee = wallet.estimate_lightning_send_fee(amount).await?.fee;
			if args.get("max_fee_sats").is_some() && fee > sats_arg(args, "max_fee_sats")? {
				bail!("refused: the payment's fee of {} sat is more than the {} allowed", fee.to_sat(), sats_arg(args, "max_fee_sats")?.to_sat());
			}
			let wait = args.get("wait").and_then(|v| v.as_bool()).unwrap_or(true);
			match wallet.pay_lightning_invoice(Invoice::Bolt11(inv), None, wait).await {
				Ok(_) => Ok(send_state(wallet.lightning_send_state(hash).await?)),
				Err(e) => match wallet.lightning_send_state(hash).await? {
					LightningSendState::Unknown => Ok(json!({ "state": "failed", "reason": format!("{:#}", e) })),
					st => Ok(send_state(st)),
				},
			}
		},
		"pay_status" => {
			let hash = hash_arg(args)?;
			let st = if bool_arg(args, "drive") {
				wallet.check_lightning_payment(hash, false).await?
			} else {
				wallet.lightning_send_state(hash).await?
			};
			Ok(send_state(st))
		},
		"pay_fee" => {
			let info = wallet.require_ark_info().await?;
			let e = wallet.estimate_lightning_send_fee(sats_arg(args, "sats")?).await?;
			Ok(with_lightning_locks(
				json!({ "fee": sat(e.fee), "gross": sat(e.gross_amount) }),
				info.htlc_send_expiry_delta, info.htlc_expiry_delta,
			))
		},
		// An invoice the server holds a payment to until the wallet claims it;
		// the wallet's daemon claims it as soon as it is held. With
		// `description_hash` (64 hex characters) the invoice commits to that
		// hash instead of carrying a memo (a payment name's: sha256 of its LNURL-pay
		// metadata, which payers that check the description hash compare), and one
		// that does not is refused.
		"invoice" => {
			let amount = sats_arg(args, "sats")?;
			let desc = args.get("description").and_then(|v| v.as_str()).map(|s| s.to_owned());
			let hash = description_hash_arg(args)?;
			let inv = match hash {
				Some(_) if desc.is_some() => bail!("give a description or a description_hash, not both"),
				Some(h) => wallet.bolt11_invoice_with_description_hash(amount, h, None).await?,
				None => wallet.bolt11_invoice(amount, desc, None).await?,
			};
			let expires_at = inv.duration_since_epoch().as_secs() + inv.expiry_time().as_secs();
			Ok(json!({
				"invoice": inv.to_string(),
				"payment_hash": PaymentHash::from(&inv).to_string(),
				"expires_at": expires_at,
			}))
		},
		// A receive's state; with `claim`, the wallet first tries to claim a payment
		// the server holds (with `wait`, until it is claimed or gone).
		"receive_status" => {
			let hash = hash_arg(args)?;
			let st = if bool_arg(args, "claim") {
				wallet.try_claim_lightning_receive(hash, bool_arg(args, "wait")).await
			} else {
				wallet.lightning_receive_state(hash).await
			};
			// The wallet knows no receive under the hash: never made, or given up.
			Ok(st.map(receive_state).unwrap_or_else(|e| json!({ "state": "unknown", "reason": format!("{:#}", e) })))
		},
		"receive_fee" => {
			let e = wallet.estimate_lightning_receive_fee(sats_arg(args, "sats")?).await?;
			Ok(json!({ "fee": sat(e.fee), "net": sat(e.net_amount) }))
		},
		// Leaves the ark to a Bitcoin address: `sats`, or everything with `all`.
		"offboard" => {
			let net = wallet.properties().await?.network;
			let dest = btc_address(net, str_arg(args, "address")?)?;
			let txid = if bool_arg(args, "all") {
				wallet.offboard_all(dest).await?
			} else {
				wallet.send_onchain(dest, sats_arg(args, "sats")?).await?
			};
			Ok(json!({ "txid": txid.to_string() }))
		},
		"offboard_fee" => {
			let net = wallet.properties().await?.network;
			let dest = btc_address(net, str_arg(args, "address")?)?;
			let e = wallet.estimate_send_onchain(&dest, sats_arg(args, "sats")?).await?;
			Ok(json!({ "fee": sat(e.fee), "gross": sat(e.gross_amount) }))
		},
		// Refreshes the coins that are due, in the server's next round. A coin whose refresh
		// is scheduled is left to the server. A refresh makes one coin, so what one call
		// refreshes fits under the server's largest coin, and the rest is refreshed at the
		// next call ([bark::Wallet::get_vtxos_to_refresh]). A coin due that is alone above
		// the largest (made before the server lowered it) cannot be refreshed: it leaves the
		// ark to the holder's own address first (`offboarded`, [crate::exit::offboard_oversized]).
		//
		// With `fee_limit` the refresh is priced first and refused, before anything is signed
		// or sent for it, when the server's fee is more than the limit allows on the coins'
		// amount ([FeeRefusal], with what the call offboarded before it). Each offboard is
		// held to the same limit on its own coin.
		"refresh" => {
			let limit = FeeLimit::from_args(args)?;
			let offboarded = crate::exit::offboard_oversized(wallet, limit.as_ref()).await?;
			let due = wallet.get_vtxos_to_refresh().await?;
			if due.is_empty() {
				return Ok(json!({ "refreshed": 0, "offboarded": offboarded }));
			}
			let n = due.len();
			let r = async {
				let Some(priced) = wallet.price_refresh(due).await? else { return Ok(None) };
				let cost = priced.cost().clone();
				within(limit.as_ref(), priced, |priced| wallet.refresh_priced(priced)).await?;
				anyhow::Ok(Some(cost))
			}.await;
			note_renewal(wallet, &r);
			let cost = r.map_err(|e| match e.downcast::<FeeRefusal>() {
				Ok(refusal) => refusal.after_offboarding(offboarded.clone()).into(),
				Err(e) => e,
			})?;
			Ok(json!({
				"refreshed": n,
				"amount": cost.as_ref().map(|c| sat(c.amount)),
				"fee": cost.as_ref().and_then(|c| c.fee).map(sat),
				"offboarded": offboarded,
			}))
		},
		// Schedules with the server the refresh of every coin that has none yet, so the
		// server renews it with the wallet closed; the wallet takes the new coin in at its
		// next sync. `except` (coin ids): the coins a Bitcoin ark watchtower covers
		// (`tower_plan`'s `no_refresh`), which get no refresh.
		//
		// A scheduled refresh cannot be taken back. With `fee_limit` every refresh is priced
		// before the first is handed to the server, and one whose fee is more than the limit
		// allows on its coins' amount refuses the call ([FeeRefusal]): none is scheduled.
		"schedule_refreshes" => {
			let limit = FeeLimit::from_args(args)?;
			let mut except = std::collections::HashSet::new();
			for v in args.get("except").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
				let id: bark::ark::VtxoId = v.as_str().unwrap_or("").parse()
					.map_err(|_| anyhow!("except: {} is not a coin id", v))?;
				except.insert(id);
			}
			let s = async {
				let priced = wallet.price_refreshes_to_schedule(&except).await?;
				let costs = priced.iter().map(|p| p.cost().clone()).collect::<Vec<_>>();
				let s = within(limit.as_ref(), priced, |priced| wallet.schedule_priced_refreshes(priced)).await?;
				anyhow::Ok((s, costs))
			}.await;
			note_renewal(wallet, &s);
			let (s, costs) = s?;
			Ok(json!({
				"scheduled": s.iter().map(|r| json!({
					"height": r.height,
					"vtxos": r.vtxos.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
					"amount": sat(r.amount),
					"fee": costs.iter().find(|c| c.height == Some(r.height) && c.vtxos == r.vtxos)
						.and_then(|c| c.fee).map(sat),
				})).collect::<Vec<_>>(),
			}))
		},
		"sync" => {
			wallet.sync().await;
			Ok(json!({}))
		},
		// What other wallets of the phrase did since this store was made: coins
		// they made or received, from the server's recovery mailbox, and coins of
		// this store they spent; then the boards the phrase's own Bitcoin coins
		// funded that no wallet of the phrase registered (one whose store was
		// lost before its board's confirmations), found on the chain.
		"catch_up" => {
			let r = wallet.catch_up_from_server().await?;
			let boards = boards_on_chain(wallet).await;
			Ok(json!({
				"recovered": r.recovery.recovered().ids().map(|i| i.to_string()).collect::<Vec<_>>(),
				"recovered_sat": sat(r.recovery.recovered().total_amount()),
				"spent_elsewhere": r.spent_elsewhere.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
				"failed": r.recovery.failed().ids().map(|i| i.to_string()).collect::<Vec<_>>(),
				"complete": r.recovery.is_complete(),
				"boards": boards,
			}))
		},
		"history" => Ok(serde_json::to_value(wallet.history().await?)?),
		"coins" => {
			let tip = wallet.chain().tip().await.ok();
			let scheduled = wallet.scheduled_refresh_heights().await?;
			let coins = wallet.vtxos().await?.into_iter().map(|v| json!({
				"id": v.vtxo.id().to_string(),
				"amount": sat(v.vtxo.amount()),
				"expiry_height": v.vtxo.expiry_height(),
				"refresh_height": scheduled.get(&v.vtxo.id()),
				"state": format!("{:?}", v.state.kind()),
			})).collect::<Vec<_>>();
			Ok(json!({ "tip": tip, "coins": coins }))
		},
		c if crate::exit::COMMANDS.contains(&c) => crate::exit::run(wallet, c, args).await,
		c if crate::tower::COMMANDS.contains(&c) => crate::tower::run(wallet, c, args).await,
		other => bail!("unknown command '{}'", other),
	}
}

#[cfg(test)]
mod test {
	use super::*;

	fn check_max_send_expiry(args: &Value, htlc_send_expiry_delta: u16) -> anyhow::Result<()> {
		let Some(max) = max_send_expiry_arg(args)? else { return Ok(()) };
		allow_send_expiry(htlc_send_expiry_delta, max)
	}

	#[test]
	fn networks() {
		assert_eq!(network("testnet4").unwrap(), Network::Testnet4);
		assert_eq!(network("regtest").unwrap(), Network::Regtest);
		assert!(network("testnet").is_err());
	}

	#[test]
	fn amounts() {
		let a = json!({ "s": "1500", "n": 2500, "bad": "1.5", "neg": -3 });
		assert_eq!(sats_arg(&a, "s").unwrap(), Amount::from_sat(1500));
		assert_eq!(sats_arg(&a, "n").unwrap(), Amount::from_sat(2500));
		assert!(sats_arg(&a, "bad").is_err());
		assert!(sats_arg(&a, "neg").is_err());
		assert!(sats_arg(&a, "missing").is_err());
	}

	#[test]
	fn one_phrase_one_wallet() {
		let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let a = seed(Network::Testnet4, phrase).unwrap();
		let b = seed(Network::Testnet4, &format!("  {}\n", phrase)).unwrap();
		assert_eq!(a.fingerprint(), b.fingerprint());
		assert!(seed(Network::Testnet4, "not a phrase").is_err());
	}

	#[test]
	fn description_hashes() {
		use bitcoin::hashes::{sha256, Hash};
		let metadata = r#"[["text/plain","Payment to alice"],["text/identifier","alice@example.com"]]"#;
		let h = sha256::Hash::hash(metadata.as_bytes());
		let hex = h.to_byte_array().iter().map(|b| format!("{:02x}", b)).collect::<String>();
		assert_eq!(description_hash_arg(&json!({ "description_hash": hex })).unwrap(), Some(h));
		assert_eq!(description_hash_arg(&json!({})).unwrap(), None);
		assert_eq!(description_hash_arg(&json!({ "description_hash": null })).unwrap(), None);
		assert!(description_hash_arg(&json!({ "description_hash": &hex[..62] })).is_err());
		assert!(description_hash_arg(&json!({ "description_hash": format!("{}zz", &hex[..62]) })).is_err());
		assert!(description_hash_arg(&json!({ "description_hash": 7 })).is_err());
	}

	#[test]
	fn addresses_keep_to_their_network() {
		let t4 = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
		assert!(btc_address(Network::Testnet4, t4).is_ok());
		assert!(btc_address(Network::Bitcoin, t4).is_err());
		assert!(btc_address(Network::Testnet4, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
	}

	/// The three lock fields `info` and `pay_fee` answer, on the objects those
	/// commands build. `max_route_delay` is the send delta less the margin, and
	/// saturates at zero. The two deltas stay as the server named them.
	fn assert_lock_fields(body: &Value, send: u16, margin: u16) {
		assert_eq!(body["htlc_send_expiry_delta"], json!(send));
		assert_eq!(body["htlc_expiry_delta"], json!(margin));
		assert_eq!(body["max_route_delay"], json!(max_route_delay(send, margin)));
		assert!(body["htlc_send_expiry_delta"].as_u64().is_some());
		assert!(body["htlc_expiry_delta"].as_u64().is_some());
		assert!(body["max_route_delay"].as_u64().is_some());
	}

	#[test]
	fn info_and_pay_fee_answer_both_htlc_deltas() {
		let info = with_lightning_locks(json!({
			"network": "regtest",
			"server_pubkey": "02aa",
			"min_board_sat": "1000",
			"max_vtxo_sat": null,
			"required_board_confirmations": 6,
			"vtxo_lifetime": 4032,
			"vtxo_exit_delta": 48,
		}), 2016, 40);
		assert_eq!(info["network"], "regtest");
		assert_eq!(info["vtxo_exit_delta"], 48);
		assert_lock_fields(&info, 2016, 40);
		assert_eq!(info["max_route_delay"], 1976);

		let fee = with_lightning_locks(json!({
			"fee": "12",
			"gross": "1012",
		}), 2016, 40);
		assert_eq!(fee["fee"], "12");
		assert_eq!(fee["gross"], "1012");
		assert_lock_fields(&fee, 2016, 40);

		// A margin longer than the send delta does not hide the wallet's own lock.
		let short = with_lightning_locks(json!({ "fee": "1", "gross": "2" }), 6, 40);
		assert_lock_fields(&short, 6, 40);
		assert_eq!(short["htlc_send_expiry_delta"], 6);
		assert_eq!(short["htlc_expiry_delta"], 40);
		assert_eq!(short["max_route_delay"], 0);

		let equal = with_lightning_locks(json!({}), 100, 100);
		assert_lock_fields(&equal, 100, 100);
		assert_eq!(equal["max_route_delay"], 0);

		let widest = with_lightning_locks(json!({}), u16::MAX, 0);
		assert_lock_fields(&widest, u16::MAX, 0);
		assert_eq!(widest["max_route_delay"], u16::MAX as u32);
	}

	#[test]
	fn max_send_expiry_allows_a_lock_within_the_cap() {
		// No cap: pay proceeds as it did before the argument existed.
		assert!(check_max_send_expiry(&json!({}), 2016).is_ok());
		assert!(check_max_send_expiry(&json!({ "max_send_expiry": null }), 1).is_err());

		for (send, max) in [(0u16, 1u64), (1, 1), (100, 100), (100, 101), (u16::MAX, u16::MAX as u64), (u16::MAX, u64::MAX)] {
			let args = json!({ "max_send_expiry": max });
			check_max_send_expiry(&args, send).unwrap_or_else(|e| panic!("send {send} under {max}: {e:#}"));
			let as_text = json!({ "max_send_expiry": max.to_string() });
			check_max_send_expiry(&as_text, send).unwrap_or_else(|e| panic!("text cap {max}: {e:#}"));
		}
		// Send 100 with a margin of 90: a route may take 10 blocks, and the coins stay locked for 100.
		assert_eq!(max_route_delay(100, 90), 10);
		check_max_send_expiry(&json!({ "max_send_expiry": 100 }), 100).unwrap();
		check_max_send_expiry(&json!({ "max_send_expiry": " 100 " }), 100).unwrap();
	}

	#[test]
	fn max_send_expiry_refuses_a_longer_lock() {
		let err = check_max_send_expiry(&json!({ "max_send_expiry": 99 }), 100).unwrap_err();
		let msg = format!("{err:#}");
		assert!(msg.contains("refused"), "{msg}");
		assert!(msg.contains("100"), "{msg}");
		assert!(msg.contains("99"), "{msg}");
		assert!(msg.contains("own Ark HTLC"), "{msg}");

		// A cap of 50 sits above the route delay of 10 and below the coin lock of 100.
		assert!(max_route_delay(100, 90) < 50);
		let err = check_max_send_expiry(&json!({ "max_send_expiry": 50 }), 100).unwrap_err();
		assert!(format!("{err:#}").contains("100"), "{err:#}");

		let err = check_max_send_expiry(&json!({ "max_send_expiry": (u16::MAX as u64) - 1 }), u16::MAX).unwrap_err();
		assert!(format!("{err:#}").contains("refused"), "{err:#}");

		// Equal is allowed; one block over is not.
		assert!(check_max_send_expiry(&json!({ "max_send_expiry": 40 }), 40).is_ok());
		assert!(check_max_send_expiry(&json!({ "max_send_expiry": 39 }), 40).is_err());
	}

	#[test]
	fn max_send_expiry_refuses_zero_and_malformed() {
		let bad = [
			json!(0),
			json!(0.0),
			json!(40.0),
			json!(-1),
			json!(1.5),
			json!("0"),
			json!("00"),
			json!(""),
			json!("  "),
			json!("-3"),
			json!("+10"),
			json!("1.0"),
			json!("1e2"),
			json!("18446744073709551616"),
			json!("99999999999999999999999"),
			json!("abc"),
			json!("10 blocks"),
			json!(null),
			json!(true),
			json!([]),
			json!({}),
		];
		for v in bad {
			let args = json!({ "max_send_expiry": v });
			let err = check_max_send_expiry(&args, 10).unwrap_err();
			let msg = format!("{err:#}");
			assert!(msg.contains("max_send_expiry"), "{v}: {msg}");
			assert!(msg.contains("positive whole number"), "{v}: {msg}");
			assert!(!msg.contains("refused:"), "{v} must fail as a bad argument, not as a lock: {msg}");
		}
		// A positive whole number still parses, including a digit string.
		assert_eq!(max_send_expiry_arg(&json!({ "max_send_expiry": 40 })).unwrap(), Some(40));
		assert_eq!(max_send_expiry_arg(&json!({ "max_send_expiry": "40" })).unwrap(), Some(40));
		assert_eq!(max_send_expiry_arg(&json!({})).unwrap(), None);
	}

	#[test]
	fn the_wallets_daemon_refreshes_no_coin_by_itself() {
		for net in [Network::Bitcoin, Network::Testnet4, Network::Signet, Network::Regtest] {
			let c = config(net, "https://ark.example", "https://esplora.example");
			// No round is joined behind the commands: they alone refresh, within their fee limit.
			assert!(!c.daemon_maintenance_refresh, "{net}");
			// Nothing else of the daemon is off: it syncs, takes in the mailbox, claims
			// Lightning payments and moves exits on.
			assert!(!c.daemon_manual_sync, "{net}");
			let default = Config::network_default(net);
			assert!(default.daemon_maintenance_refresh, "{net}: Bark's own default is on");
			assert_eq!(c.daemon_sync_interval_secs, default.daemon_sync_interval_secs);
			assert_eq!(c.vtxo_refresh_expiry_threshold, default.vtxo_refresh_expiry_threshold);
			assert_eq!(c.lightning_receive_claim_retries, default.lightning_receive_claim_retries);
			assert_eq!(c.htlc_recv_claim_delta, default.htlc_recv_claim_delta);
		}
	}

	#[test]
	fn refresh_and_schedule_refreshes_take_the_same_fee_limit() {
		// Both commands read it the same way, beside their other arguments; absent is no limit.
		assert_eq!(FeeLimit::from_args(&json!({})).unwrap(), None);
		assert_eq!(FeeLimit::from_args(&json!({ "except": ["x"] })).unwrap(), None);
		let limit = FeeLimit::from_args(&json!({
			"except": [],
			"fee_limit": { "bps": 100, "floor_sats": "1000", "cap_sats": 100_000 },
		})).unwrap().expect("a limit");
		assert_eq!(limit.ceiling(Amount::from_sat(1_000_000)), Amount::from_sat(10_000));

		// One that is not a limit is an error, never no limit.
		for bad in [json!(null), json!(0), json!({}), json!({ "bps": 0, "floor_sats": 1, "cap_sats": 1 })] {
			let err = FeeLimit::from_args(&json!({ "fee_limit": bad })).unwrap_err();
			assert!(format!("{err:#}").contains("fee_limit"), "{bad}: {err:#}");
		}
	}

	#[test]
	fn the_limits_own_refusal_says_nothing_of_the_server() {
		use crate::fee_limit::{Charge, Cost};
		let limit = FeeLimit::new(100, Amount::from_sat(1_000), Amount::from_sat(100_000)).unwrap();
		let refusal = limit.allow(&Cost {
			what: Charge::Refresh,
			vtxos: vec![],
			amount: Amount::from_sat(1_000_000),
			fee: Some(Amount::from_sat(990_000)),
			height: None,
		}).unwrap_err();

		// The server was not asked: what it last did stands.
		assert_eq!(server_refused::<()>(&Err(refusal.clone().into())), None);
		assert_eq!(server_refused::<()>(&Err(anyhow::Error::from(refusal).context("renewing"))), None);
		// The server's own word is noted, as before.
		assert_eq!(server_refused(&Ok(())), Some(false));
		assert_eq!(server_refused::<()>(&Err(anyhow!("round failed: the server refused"))), Some(true));
		assert_eq!(server_refused::<()>(&Err(anyhow!("refused: something else"))), Some(true));
	}

	#[test]
	fn pay_validates_max_send_expiry_before_state_lookup() {
		// Valid BOLT11 invoice with payment secret so parse_pay_args reaches max_send_expiry validation.
		let valid_invoice = "lntbs100u1p5j0x82sp5d0rwfh7tgrrlwsegy9rx3tzpt36cqwjqza5x4wvcjxjzscfaf6jspp5d8q7354dg3p8h0kywhqq5dq984r8f5en98hf9ln85ug0w8fx6hhsdqqcqzpc9qyysgqyk54v7tpzprxll7e0jyvtxcpgwttzk84wqsfjsqvcdtq47zt2wssxsmtjhz8dka62mdnf9jafhu3l4cpyfnsx449v4wstrwzzql2w5qqs8uh7p";
		let (_, cap) = parse_pay_args(&json!({ "invoice": valid_invoice })).unwrap();
		assert_eq!(cap, None);
		let (_, cap) = parse_pay_args(&json!({ "invoice": valid_invoice, "max_send_expiry": 144 })).unwrap();
		assert_eq!(cap, Some(144));
		for bad in [json!(0), json!(null), json!(40.0), json!("abc"), json!("18446744073709551616")] {
			let err = parse_pay_args(&json!({ "invoice": valid_invoice, "max_send_expiry": bad })).unwrap_err();
			assert!(format!("{err:#}").contains("max_send_expiry"), "{bad}: {err:#}");
		}
	}
}
