//! The wallet's commands by name, with JSON arguments and JSON answers, for a
//! program that embeds the library and drives it as the `arca` command line
//! is driven: a browser worker (`wallet-wasm/`) or a mobile app's core. Each
//! program adds only its transport, its pause and its store; the commands,
//! their arguments, what runs before each, and the shape of a refusal are
//! these, so that every embedding says the same things in the same words.
//!
//! [`run`] answers `{"result", "start", "cost"}`: the command's JSON, what the
//! start of the command found (the witness of the operator's signer's record,
//! and the re-check of every coin against the chain), which the command line
//! runs on every start and prints when it changed something, and what each
//! part cost (`{"start", "command"}`, each `{"ms", "node", "operator"}`: the
//! milliseconds and the requests made of the node and of the operator). A refusal is
//! [`refusal`]: the JSON the command line prints, `{"error": {"kind",
//! "message"}}`, with the server's `code` and `status` when the server refused;
//! [`run_answer`] adds what the command cost before it was refused (`cost`).

use std::str::FromStr;

use elements::hashes::{sha256, Hash};
use elements::AssetId;
use serde_json::{json, Value};

use super::keys::Keys;
use super::{Config, Error, Wallet};

/// Every command [`run`] takes, with its arguments.
pub const COMMANDS: &str = "info, address, openamp_key, balance, coins {held?, brief?}, record {leaf_id}, board_quote {asset, amount, fee_asset?}, \
	board {asset, amount, fee_asset?, shown?}, boards, receive {asset?, amount?, channels?}, forget_request {owner}, send {request, amount?, route?, \
	asset?, shown?, max_fee?}, send_quote {request, amount?, route?, asset?}, mailbox, restore {at_once?}, restore_from_trees {trees, untagged?}, restore_history {budget_ms?}, quote {leaves?, max_fee_ppm?, piece?, pieces?}, participate {leaves?, not_before?, max_fee_ppm?, piece?, pieces?, shown}, \
	participations, settle_quote {asset, value, expiry}, sync {catch_up?, deposits?, budget_ms?}, deposits {budget_ms?}, hand_over_forfeits, schedule, recheck, compact {retain_seconds?, vacuum?}, exit_quote {leaf_id, fee_asset?}, exit {leaf_id, fee_asset?, shown?}, speed_up {txid, fee_asset?, rate?, max_fee?}, \
	refresh_received {max_fee_ppm?, leaves?}, refresh_needed {idle_seconds?}, withdraw_participation {participation}, refusals, \
	take_quote {order, amount?, max_fee_ppm?}, take {order, amount?, max_fee_ppm?, shown?}, order_quote {sell, amount, want, rate_num, \
	rate_den, min_lot?, expiry, maker_prog?, max_fee_ppm?}, order_place {sell, amount, want, rate_num, rate_den, min_lot?, expiry, \
	maker_prog?, max_fee_ppm?, shown?}, orders, order_refund {order, fee_asset?}, order_fill_quote and order_fill (take_quote and take, \
	by the name an order's side goes by), swap_offer {give_asset, give, want_asset, want, leaves?}, swap_read {offer, accept_near_deadline?}, \
	swap_accept {offer, accept_near_deadline?, shown?}, swap_complete {accept, accept_near_deadline?}, swap_cancel {swap}, swaps {swaps?, open?}, btc_swap_offer {gives, asset, atoms, sats, lapse_seconds?, bitcoin}, btc_swap_read {offer, \
	bitcoin}, btc_swap_take {offer, bitcoin}, btc_swap_complete {take, bitcoin}, btc_swap_follow {swap?, bitcoin}, btc_swap_bitcoin \
	{swap, result}, btc_swaps, btc_swap_cancel {swap}, lightning_pay_quote {invoice, asset?, max_fee_ppm?, timeout?, leaves?}, lightning_pay {invoice, \
	asset?, max_fee_ppm?, timeout?, shown?, leaves?}, lightning_payments, lightning_receive_quote {asset, amount, max_fee_ppm?}, lightning_receive \
	{asset, amount, description?, max_fee_ppm?, hash?}, lightning_receive_preimage {hash, preimage}, lightning_receive_ready {hash, \
	need_seconds}, lightning_receives, lightning_lookup {hash}, lightning_post_preimage {hash, preimage}, lock_request {asset, amount, hash, min_timeout?}, lock_to {request, timeout}, lock_ready {hash, \
	need_seconds}, lock_claim {hash, preimage}, lock_refund {hash}, lock_paid {hash}, lock_unpaid {hash}, lock_preimage {hash, preimage}, lock_status {hash}, locks, distribute_quote {asset, claims: [{key, amount}]}, distribute {asset, claims, \
	return_address?, shown?, deadline?, vest?}, distributions, claims {scan?}, claim {claims?, scan?}, plan_quote {leaves?, expiries?, max_fee_ppm?}, \
	plan {leaves?, expiries?, max_fee_ppm?}, plans, owed, plan_cancel {plan}, plan_release {leaves, max_fee_ppm?}, care {scan?, expiries?, max_fee_ppm?, plan_within?, channels?, no_open?}, \
	order_rest_quote {sell, amount, want, rate_num, rate_den, min_lot?, expiry, max_fee_ppm?}, order_rest {sell, amount, want, \
	rate_num, rate_den, min_lot?, expiry, max_fee_ppm?, shown?}, order_resting {orders?, brief?}, order_fill_resting_quote {order, amount?}, \
	order_fill_resting {order, amount?, shown?}, order_cancel_resting_quote {order}, order_cancel_resting {order, shown?}, \
	order_refresh_resting_quote {order, max_fee_ppm?}, order_refresh_resting {order, max_fee_ppm?, shown?}, supply {asset}, \
	bond, bond_evidence, watch_bond {evidence?: [line], fee_asset?}, instant_budget {share}, instant_limit {value}, coin_places, settle_first {coins? | asset?, max_fee_ppm?}, supervised_check {txid, vout}, channels, channel_open {leaves?, \
	capacity, keep?, max_fee_ppm?}, channel_sync {leaf_id?}, channel_pay {leaf_id, to, amount}, channel_fold {leaf_id}, channel_exit {leaf_id, \
	fee_asset?}, channel_code {address?}, leaf_template {template?}, require_checkpoint_exit {on?}, offboard_quote {asset, amount | coins | value + expiry, address | script, max_fee_ppm?}, \
	offboard {asset, amount | coins, address | script, fee_asset?, max_fee_ppm?, shown?, payment_id?}, offboards";

/// A refusal as the command line prints it.
pub fn refusal(e: &Error) -> Value {
	let mut out = json!({"error": {"kind": e.kind(), "message": e.to_string()}});
	if let Error::Server { code, status, .. } = e {
		out["error"]["code"] = json!(code);
		out["error"]["status"] = json!(status);
	}
	if let Error::SwapRefused { swap, status, code, coin, whose, .. } = e {
		out["error"]["code"] = json!(code);
		out["error"]["status"] = json!(status);
		out["error"]["swap"] = json!(swap);
		out["error"]["coin"] = json!(coin);
		out["error"]["whose"] = json!(whose);
	}
	if let Error::Short { asset, most, all, live, .. } = e {
		out["error"]["asset"] = json!(asset);
		out["error"]["most"] = json!(most.to_string());
		if let Some(a) = all {
			out["error"]["all"] = json!(a.to_string());
		}
		if let Some(l) = live {
			out["error"]["live"] = json!(l.to_string());
		}
	}
	if let Error::Planned { asset, release, .. } = e {
		out["error"]["asset"] = json!(asset);
		out["error"]["release"] = json!(release);
	}
	if let Error::Shaped { asset, fee, .. } = e {
		out["error"]["asset"] = json!(asset);
		out["error"]["fee"] = json!(fee.to_string());
	}
	if let Error::SettleFirst { asset, coins, wait, .. } = e {
		out["error"]["asset"] = json!(asset);
		out["error"]["coins"] = json!(coins);
		if let Some((most, usual, step)) = wait {
			out["error"]["final_in_seconds"] = json!(most);
			out["error"]["usual_in_seconds"] = json!(usual);
			out["error"]["waiting_for"] = json!(step);
		}
	}
	if let Error::InChannel { asset, close, side, most, fee, .. } = e {
		out["error"]["asset"] = json!(asset);
		out["error"]["close"] = json!(close);
		out["error"]["side"] = json!(side.to_string());
		if let Some(m) = most {
			out["error"]["most"] = json!(m.to_string());
		}
		if let Some(f) = fee {
			out["error"]["fee"] = json!(f.to_string());
		}
	}
	out
}

/// A refresh's `piece` and `pieces` (`quote`, `participate`): with `piece`,
/// each asset's new value is cut into up to `pieces` (default and at most
/// [`super::round::MAX_PIECES`]) leaves of `piece` atoms and one leaf of the
/// rest; the leaves each asset makes, or `None` without `piece`.
fn in_pieces(quote: &mut super::round::RefreshQuote, a: &Value) -> Result<Option<Value>, Error> {
	let Some(piece) = opt_u64(&a["piece"], "the piece")? else {
		if !a["pieces"].is_null() {
			return Err(Error::Parse("pieces without a piece: name the size of each".into()));
		}
		return Ok(None);
	};
	let count = opt_u64(&a["pieces"], "the pieces")?.unwrap_or(super::round::MAX_PIECES as u64);
	if count == 0 {
		return Err(Error::Parse("pieces of 0: at least one".into()));
	}
	Ok(Some(quote.in_pieces(piece, count.min(super::round::MAX_PIECES as u64) as usize)?))
}

/// The name of the store of the wallet of `mnemonic`: one per wallet, named
/// after its mailbox key, so that two mnemonics never meet in one store.
pub fn store_name(mnemonic: &str) -> Result<String, Error> {
	let keys = Keys::new(mnemonic.trim(), 0, 1)?;
	let k = keys.mailbox()?.x_only_public_key().0.serialize();
	let h = sha256::Hash::hash(&k).to_byte_array();
	Ok(format!("arca-{}.sqlite", h[..8].iter().map(|b| format!("{:02x}", b)).collect::<String>()))
}

/// The configuration a wallet is created with, from JSON: `{"server",
/// "node_url", "node_user"?, "node_password"?, "exit_delay_units"?,
/// "min_exit_delay_units"?, "max_exit_delay_units"?}`, the delays as
/// [`Config::spec_delays`] sets them unless given. In place of `server`,
/// `{"from_registry": KEY, "registry": URL}` joins the operator of key `KEY`
/// that the registry at `URL` lists: its record's signature is checked, its
/// address is the server's, and the wallet is created only when the server
/// shows the record's key, chain and keepers ([`super::registry`]).
pub fn config(c: &Value) -> Result<Config, Error> {
	let (server, expect) = match c["from_registry"].as_str().filter(|k| !k.is_empty()) {
		Some(key) => {
			if c.get("server").is_some_and(|s| !s.is_null()) {
				return Err(Error::Parse("the server and from_registry: name one".into()));
			}
			let registry = super::registry::RegistryClient::new(req_str(&c["registry"], "the registry")?)?;
			let (record, _) = registry.operator(key)?;
			let api = record["api"].as_str().unwrap_or("").to_string();
			(api, Some(super::registry::Expected::of(&record)?))
		},
		None => (req_str(&c["server"], "the server")?.to_string(), None),
	};
	let mut cfg = Config::spec_delays(&server, req_str(&c["node_url"], "the node")?);
	cfg.expect = expect;
	cfg.node_user = c["node_user"].as_str().map(String::from);
	cfg.node_password = c["node_password"].as_str().map(String::from);
	for (k, slot) in [("exit_delay_units", &mut cfg.exit_delay_units), ("min_exit_delay_units", &mut cfg.min_exit_delay_units),
		("max_exit_delay_units", &mut cfg.max_exit_delay_units)]
	{
		if let Some(v) = opt_u64(&c[k], k)? {
			*slot = u16::try_from(v).map_err(|_| Error::Refused(format!("{} is out of range", k)))?;
		}
	}
	Ok(cfg)
}

/// The operators the registry at `registry` lists, each record's signature
/// checked, as `arca operators` prints them; with `genesis`, those of that
/// chain only.
pub fn operators(registry: &str, genesis: Option<&str>) -> Result<Value, Error> {
	super::registry::RegistryClient::new(registry)?.operators(genesis)
}

/// Runs one command, as `arca <command>` does, `args` a JSON object of its
/// arguments ([`COMMANDS`]). The answer is `{"result", "start", "cost"}`.
pub fn run(w: &mut Wallet, command: &str, args: &Value) -> Result<Value, Error> {
	let (result, start, cost) = run_costed(w, command, args);
	Ok(json!({"result": result?, "start": start, "cost": cost}))
}

/// [`run`], its refusal the JSON [`refusal`] makes with what the command
/// cost before it was refused (`cost`, as [`run`] answers it): a program
/// that logs a slow command names one refused after a long time as well,
/// with what it waited on.
pub fn run_answer(w: &mut Wallet, command: &str, args: &Value) -> Result<Value, Value> {
	let (result, start, cost) = run_costed(w, command, args);
	match result {
		Ok(result) => Ok(json!({"result": result, "start": start, "cost": cost})),
		Err(e) => {
			let mut out = refusal(&e);
			out["cost"] = cost;
			Err(out)
		},
	}
}

/// [`run`]'s parts: the command's answer or refusal, what its start found,
/// and what each part cost.
fn run_costed(w: &mut Wallet, command: &str, args: &Value) -> (Result<Value, Error>, Value, Value) {
	// Every command reads the chain as it is when it starts: the view the
	// chain source keeps is looked at again before its first read.
	w.chain.new_command();
	// A command that reads only may answer from a look another made a moment
	// ago, when its caller runs it as one of a burst and says so; one that
	// takes a coin or signs a spend always looks first.
	if args["shared_view"].as_bool() == Some(true) && reads_only(command) {
		w.chain.share_view();
	}
	// The server's terms a moment old serve a read; a command that takes a
	// coin, signs or broadcasts reads them again, and sees an operator showing
	// another key before it signs anything.
	if !reads_only(command) {
		w.server.forget_info();
	}
	// What the command cost, in time and in requests of the node and of the
	// operator, the part before it (the witness and the re-check) apart: what
	// a program logs of a slow command.
	let t0 = web_time::Instant::now();
	let (n0, _) = w.chain.calls();
	let by0 = w.chain.asked_by_method();
	let op0 = super::chain::operator_calls();
	let g0 = super::chain::gaps();
	let start = start(w, command, args["recheck"].as_str() == Some("coins"));
	let (t1, (n1, _), g1) = (web_time::Instant::now(), w.chain.calls(), super::chain::gaps());
	let by1 = w.chain.asked_by_method();
	let result = command_of(w, command, args);
	// What the command's searches read of the chain is kept for the next
	// session; a store that cannot keep it costs that session the reads, no
	// more.
	let _ = w.keep_chain_seen();
	let (n2, _) = w.chain.calls();
	let mut cost = json!({
		"start": {"ms": (t1 - t0).as_millis() as u64, "node": n1 - n0, "operator": g1 - g0},
		"command": {"ms": t1.elapsed().as_millis() as u64, "node": n2 - n1, "operator": super::chain::gaps() - g1},
	});
	// The milliseconds the command waited for the operator's answers.
	cost["operator_ms"] = json!(super::chain::operator_between(&op0, &super::chain::operator_calls()).0);
	// Where a part made many requests of the node one read at a time, the
	// methods it made them with: what names the read to batch or keep.
	for (part, before, after) in [("start", &by0, &by1), ("command", &by1, &w.chain.asked_by_method())] {
		let alone = cost_by_method(before, after);
		if alone.as_object().is_some_and(|o| !o.is_empty()) {
			cost[part]["alone"] = alone;
		}
	}
	(result, start, cost)
}

/// The requests made one read at a time between `before` and `after`
/// ([`super::chain::ChainSource::asked_by_method`]), by method, when they number
/// more than [`ALONE_NAMED`]; else nothing.
pub(crate) fn cost_by_method(before: &std::collections::BTreeMap<String, u64>, after: &std::collections::BTreeMap<String, u64>) -> Value {
	let by: serde_json::Map<String, Value> = after.iter()
		.map(|(m, n)| (m.clone(), n - before.get(m).copied().unwrap_or(0)))
		.filter(|(_, n)| *n > 0).map(|(m, n)| (m, json!(n))).collect();
	if by.values().filter_map(Value::as_u64).sum::<u64>() > ALONE_NAMED { Value::Object(by) } else { json!({}) }
}

/// How many requests made one read at a time a part of a command makes
/// before its cost names them by method.
pub(crate) const ALONE_NAMED: u64 = 50;

/// The commands that only read, of the wallet, the node, the operator or an
/// offer, and take no coin, sign nothing and broadcast nothing.
fn reads_only(command: &str) -> bool {
	matches!(command, "address" | "openamp_key" | "balance" | "coins" | "record" | "refusals" | "participations" | "exit_quote" | "schedule"
		| "orders" | "swaps" | "plans" | "lightning_payments" | "lightning_receives" | "offboards"
		| "info" | "supply" | "leaf_template" | "require_checkpoint_exit" | "board_quote" | "quote" | "settle_quote" | "take_quote" | "order_fill_quote" | "order_quote"
		| "order_rest_quote" | "order_fill_resting_quote" | "order_cancel_resting_quote" | "order_refresh_resting_quote" | "offboard_quote" | "lightning_pay_quote"
		| "lightning_receive_quote" | "distribute_quote" | "plan_quote" | "swap_read" | "btc_swap_read" | "boards" | "channels" | "send_quote" | "refresh_needed" | "coin_places"
		| "locks" | "lock_status")
}

/// What `arca` runs before a command: the witness (unless the command stays
/// on this machine and the node), then the re-check (unless the command is
/// itself `recheck`, `sync`, `hand_over_forfeits` or `schedule`). With `coins_only` (the argument
/// `"recheck": "coins"`), the re-check is the part that concerns the coins
/// ([`Wallet::recheck_coins`]): a program that answers others from the
/// wallet asks for it on its answer path, and runs `sync` on a timer.
fn start(w: &mut Wallet, command: &str, coins_only: bool) -> Value {
	// `hand_over_forfeits` witnesses itself, as it signs; so does `sync`,
	// as its pass starts and before each step and signature after
	// ([`Wallet::sync_sliced`]).
	let local = matches!(command, "address" | "openamp_key" | "balance" | "coins" | "record" | "refusals" | "participations" | "exit" | "exit_quote" | "speed_up" | "schedule"
		| "hand_over_forfeits" | "sync" | "deposits" | "compact"
		| "orders" | "order_refund" | "swaps" | "plans" | "lightning_payments" | "lightning_receives" | "offboards");
	// A command that reads only, of the operator or an offer, skips the
	// witness: it guards the coins the wallet takes and the spends it signs
	// through the operator, and every command that does either still runs it
	// first. A read-only command spares a slow or far link that round trip.
	let local = local || reads_only(command);
	let mut out = json!({});
	if !local {
		out["witness"] = match w.witness() {
			Ok(v) => v,
			Err(e) => json!({"error": {"kind": e.kind(), "message": format!("the witness on start could not run ({}): the wallet takes \
				no coin and signs no spend through the operator until a witness succeeds", e)}}),
		};
	}
	if !matches!(command, "recheck" | "sync" | "schedule" | "hand_over_forfeits" | "deposits" | "compact") {
		// Every coin's bases once a tip; the lineage watch, which a spend in
		// the mempool calls for, before every command.
		if let Ok(Some(tip)) = w.tip_rechecked() {
			out["recheck"] = match w.recheck_lineages() {
				Ok(mut v) => { v["tip"] = json!(tip); v },
				Err(e) => json!({"error": {"kind": e.kind(), "message": format!("the re-check on start could not run: {}", e)}}),
			};
			return out;
		}
		out["recheck"] = match if coins_only { w.recheck_coins() } else { w.recheck() } {
			Ok(v) => v,
			Err(e) => json!({"error": {"kind": e.kind(), "message": format!("the re-check on start could not run: {}", e)}}),
		};
	}
	out
}

fn command_of(w: &mut Wallet, command: &str, a: &Value) -> Result<Value, Error> {
	match command {
		"info" => w.info(),
		"supply" => w.supply(asset(req_str(&a["asset"], "the asset")?)?),
		"leaf_template" => w.leaf_template(a["template"].as_str()),
		"require_checkpoint_exit" => w.require_checkpoint_exit(a["on"].as_bool()),
		"bond" => w.bond(),
		"bond_evidence" => w.bond_evidence_all().map(|(l, unread)| json!({"lines": l, "unread": unread})),
		"instant_budget" => {
			let share = match &a["share"] {
				Value::String(t) => t.clone(),
				Value::Number(n) => n.to_string(),
				_ => return Err(Error::Parse("the share is missing: a share of the bond such as \"0.1\", or \"off\"".into())),
			};
			w.set_instant_budget_text(&share)
		},
		// Atoms of the reference unit, as text or a number, or "off".
		"instant_limit" => {
			let value = match &a["value"] {
				Value::String(t) => t.clone(),
				Value::Number(n) => n.to_string(),
				_ => return Err(Error::Parse("the value is missing: atoms of the reference unit, or \"off\"".into())),
			};
			w.set_instant_limit_text(&value)
		},
		"coin_places" => w.coin_places(),
		"settle_first" => {
			let coins: Vec<String> = a["coins"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(String::from)).collect();
			w.settle_first_spread(&coins, opt_asset(&a["asset"])?, opt_u64(&a["max_fee_ppm"], "the fee bound")?, a["spread"] == json!(true))
		},
		"watch_bond" => {
			let lines = a["evidence"].as_array().cloned().unwrap_or_default();
			let fee = a["fee_asset"].as_str().map(asset).transpose()?;
			w.watch_bond(&lines, fee)
		},
		"supervised_check" => {
			let txid = elements::Txid::from_str(req_str(&a["txid"], "the round")?).map_err(|e| Error::Parse(format!("the round: {}", e)))?;
			let vout = opt_u64(&a["vout"], "the batch output")?.ok_or_else(|| Error::Parse("the batch output is missing".into()))?;
			w.supervised_check(txid, u32::try_from(vout).map_err(|_| Error::Parse("the batch output is out of range".into()))?)
		},
		"address" => w.address(),
		"openamp_key" => w.openamp_key().map(|k| json!({"key": k.to_string(), "path": "m/5/0"})),
		"balance" => w.balance(),
		"coins" => w.coins_listed(a["held"].as_bool() == Some(true), a["brief"].as_bool() == Some(true)),
		"record" => w.record(req_str(&a["leaf_id"], "the coin")?),
		"board" => {
			let amount = opt_u64(&a["amount"], "the amount")?.ok_or_else(|| Error::Parse("the amount is missing".into()))?;
			// With `shown`, the board goes ahead only on the fee the program
			// showed (a `board_quote`'s `fee`).
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.board_shown(asset(req_str(&a["asset"], "the asset")?)?, amount, opt_asset(&a["fee_asset"])?, shown)
		},
		"board_quote" => {
			let amount = opt_u64(&a["amount"], "the amount")?.ok_or_else(|| Error::Parse("the amount is missing".into()))?;
			w.board_quote(asset(req_str(&a["asset"], "the asset")?)?, amount, opt_asset(&a["fee_asset"])?)
		},
		"boards" => w.boards(),
		// `"channels": false` names none of the wallet's channels.
		"receive" => w.receive_with(opt_asset(&a["asset"])?, opt_u64(&a["amount"], "the amount")?, a["channels"].as_bool() != Some(false)),
		"forget_request" => w.forget_request(req_str(&a["owner"], "the request's key")?),
		"send" => {
			// With `shown`, the payment goes ahead only on the route, fee and
			// coins the program showed (a `send_quote`'s); with `max_fee`, only
			// on a fee of at most that, in atoms of the asset paid (the most a
			// program said it could be before it could quote it).
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.send_shown(req_str(&a["request"], "the receive request")?, opt_u64(&a["amount"], "the amount")?, opt_asset(&a["asset"])?,
				a["route"].as_str(), shown, opt_most(&a["max_fee"], "the most the fee may be")?)
		},
		"send_quote" => w.send_quote_routed(req_str(&a["request"], "the receive request")?, opt_u64(&a["amount"], "the amount")?,
			opt_asset(&a["asset"])?, a["route"].as_str()),
		"channel_code" => w.channel_code(a["address"].as_str()),
		"mailbox" => w.mailbox(),
		// `at_once`: every coin checked before it returns, the history with
		// them. Otherwise the program runs `deposits` as soon as it returns
		// (`deposits.owed`), and `sync` steps through the history.
		"restore" => w.restore_with(a["at_once"].as_bool() == Some(true)),
		// From published trees alone, the server not asked: `trees`, each as
		// `/v1/tree` serves it; `untagged` also looks at the leaves whose
		// nonces carry no tag, by their keys.
		"restore_from_trees" => w.restore_from_trees(a["trees"].as_array().map(Vec::as_slice).unwrap_or_default(),
			a["untagged"].as_bool() == Some(true)),
		// One step of the coins a restore left to be checked after it, or with
		// `budget_ms` a slice of about that long; `sync` runs a slice too.
		// `{"left": 0}` once none is left.
		"restore_history" => w.restore_history_within(opt_u64(&a["budget_ms"], "the slice's time")?)
			.and_then(|v| Ok(v.unwrap_or(json!({"left": w.history_left()?})))),
		"quote" => {
			let mut quote = w.refresh_quote(&leaves(a)?, opt_u64(&a["max_fee_ppm"], "the fee bound")?)?;
			match in_pieces(&mut quote, a)? {
				Some(made) => Ok(json!({"coins": quote.coins(), "pieces": made})),
				None => Ok(json!({"coins": quote.coins()})),
			}
		},
		"participate" => {
			// The fee is shown before anything is signed: the program shows
			// the quote, and the participation goes ahead only on the very
			// fees it showed.
			let mut quote = w.refresh_quote(&leaves(a)?, opt_u64(&a["max_fee_ppm"], "the fee bound")?)?;
			in_pieces(&mut quote, a)?;
			let now = json!(quote.coins());
			if a["shown"] != now {
				return Err(Error::Refused(format!("the refresh fees changed since they were shown; they are now {}", now)));
			}
			let not_before = opt_u64(&a["not_before"], "not before")?
				.map(|t| u32::try_from(t).map_err(|_| Error::Parse("not before is out of range".into()))).transpose()?;
			w.participate(quote, not_before)
		},
		"participations" => w.participations(),
		"channels" => w.channels(),
		"channel_open" => {
			let capacity = opt_u64(&a["capacity"], "the operator's side")?.ok_or_else(|| Error::Parse("the capacity is missing".into()))?;
			w.channel_open(&leaves(a)?, capacity, opt_u64(&a["keep"], "what is kept beside the channel")?, opt_u64(&a["max_fee_ppm"], "the fee bound")?)
		},
		"channel_sync" => match a["leaf_id"].as_str().filter(|l| !l.is_empty()) {
			Some(l) => w.channel_sync(l),
			None => w.channel_sync_all(),
		},
		"channel_pay" => {
			let amount = opt_u64(&a["amount"], "the amount")?.ok_or_else(|| Error::Parse("the amount is missing".into()))?;
			w.channel_pay(req_str(&a["leaf_id"], "the channel")?, req_str(&a["to"], "the receiving channel")?, amount)
		},
		"channel_fold" => w.channel_fold(req_str(&a["leaf_id"], "the channel")?),
		"channel_exit" => w.channel_exit(req_str(&a["leaf_id"], "the channel")?, a["fee_asset"].as_str().map(asset).transpose()?),
		// The fee of refreshing a coin the wallet is about to receive, before
		// it holds it (a swap's coin, its expiry from `swap_read`'s dates).
		"settle_quote" => {
			let value = opt_u64(&a["value"], "the value")?.ok_or_else(|| Error::Parse("the value is missing".into()))?;
			let expiry = opt_u64(&a["expiry"], "the expiry")?.ok_or_else(|| Error::Parse("the expiry is missing".into()))?;
			let expiry = u32::try_from(expiry).map_err(|_| Error::Parse("the expiry is out of range".into()))?;
			w.settle_quote(asset(req_str(&a["asset"], "the asset")?)?, value, expiry)
		},
		// `"catch_up": false` from a program that is the only store of its
		// mnemonic ([`super::Wallet::sync_catching_up`]).
		// `"deposits": false` leaves the watchtowers' step to the command
		// `deposits` ([`super::Wallet::sync_parts`]).
		"sync" => w.sync_sliced(a["catch_up"].as_bool() != Some(false), a["deposits"].as_bool() != Some(false),
			opt_u64(&a["budget_ms"], "the budget")?),
		"deposits" => w.deposits_within(opt_u64(&a["budget_ms"], "the budget")?),
		"hand_over_forfeits" => w.hand_over_forfeits(),
		"schedule" => w.sync_schedule(),
		"recheck" => w.recheck(),
		"compact" => w.compact(opt_u64(&a["retain_seconds"], "the retention window")?, a["vacuum"].as_bool().unwrap_or(true)),
		"exit" => {
			// With `shown`, the path is broadcast only on the fees the program
			// showed (an `exit_quote`'s `unroll`).
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.exit_shown(req_str(&a["leaf_id"], "the coin")?, opt_asset(&a["fee_asset"])?, shown)
		},
		"exit_quote" => w.exit_quote(req_str(&a["leaf_id"], "the coin")?, opt_asset(&a["fee_asset"])?),
		// A transaction of the wallet's waiting in the mempool, sped up by a
		// child (CPFP); `rate` in atoms of the reference unit a kvB.
		"speed_up" => {
			let txid = elements::Txid::from_str(req_str(&a["txid"], "the transaction")?)
				.map_err(|e| Error::Parse(format!("the transaction: {}", e)))?;
			w.speed_up(txid, opt_asset(&a["fee_asset"])?, opt_u64(&a["rate"], "the rate")?, opt_most(&a["max_fee"], "the most it may pay")?)
		},
		// `leaves`: those coins alone (what one rule of refresh_needed names).
		"refresh_received" => {
			let only: Option<Vec<String>> = a["leaves"].as_array().map(|l| l.iter().filter_map(|x| x.as_str().map(str::to_string)).collect());
			w.refresh_received_of(opt_u64(&a["max_fee_ppm"], "the fee bound")?, only.as_deref())
		},
		"refresh_needed" => w.refresh_needed(opt_u64(&a["idle_seconds"], "the idle seconds")?),
		"withdraw_participation" => w.withdraw_participation(req_str(&a["participation"], "the participation")?),
		"refusals" => w.refusals(),
		// The order as the relay serves it: its JSON, as text or as an
		// object.
		"take_quote" | "order_fill_quote" => w.take_quote(&order(a)?, opt_u64(&a["amount"], "the amount")?, opt_u64(&a["max_fee_ppm"], "the fee bound")?),
		"take" | "order_fill" => {
			// With `shown`, the take goes ahead only on the fill, price and
			// fee the program showed (a `take_quote`'s).
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.take(&order(a)?, opt_u64(&a["amount"], "the amount")?, opt_u64(&a["max_fee_ppm"], "the fee bound")?, shown)
		},
		// An order placed on the chain from the wallet's leaves: its terms as
		// an object (`super::order::ask_of`).
		"order_quote" => w.order_quote(&super::order::ask_of(a)?, opt_u64(&a["max_fee_ppm"], "the fee bound")?),
		"order_place" => {
			// With `shown`, the order is placed only on the fee and the coins
			// the program showed (an `order_quote`'s).
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.order_place(&super::order::ask_of(a)?, opt_u64(&a["max_fee_ppm"], "the fee bound")?, shown)
		},
		"orders" => w.orders(),
		"offboard_quote" | "offboard" => {
			let asset = asset(req_str(&a["asset"], "the asset")?)?;
			let script = w.offboard_script(a["address"].as_str(), a["script"].as_str())?;
			let max_fee_ppm = opt_u64(&a["max_fee_ppm"], "the fee bound")?;
			// `value` and `expiry` (a quote only): moving the whole of a coin
			// the wallet is about to receive, before it holds it.
			if command == "offboard_quote" && !a["value"].is_null() {
				if !a["amount"].is_null() || !a["coins"].is_null() {
					return Err(Error::Parse("an offboard quote of a coin's value names no amount and no coins".into()));
				}
				let value = opt_u64(&a["value"], "the value")?.ok_or_else(|| Error::Parse("the value is missing".into()))?;
				let expiry = opt_u64(&a["expiry"], "the expiry")?.ok_or_else(|| Error::Parse("the expiry is missing".into()))?;
				let expiry = u32::try_from(expiry).map_err(|_| Error::Parse("the expiry is out of range".into()))?;
				return w.offboard_whole_quote(asset, value, expiry, &script, max_fee_ppm);
			}
			// `coins`: the whole of those coins, less the fee, with no change.
			let named = if a["coins"].is_null() { None } else { Some(strings(&a["coins"], "the coins")?) };
			let of = match &named {
				Some(ids) if a["amount"].is_null() => super::offboard::OffboardOf::Coins(ids),
				Some(_) => return Err(Error::Parse("an offboard of named coins pays what they hold less the fee: name no amount".into())),
				None => super::offboard::OffboardOf::Amount(opt_u64(&a["amount"], "the amount")?
					.ok_or_else(|| Error::Parse("the amount is missing".into()))?),
			};
			if command == "offboard_quote" {
				return w.offboard_quote_of(asset, of, &script, max_fee_ppm);
			}
			// With `shown`, the offboard goes ahead only on the fee, coins,
			// amount and change the program showed (an `offboard_quote`'s).
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			// With `payment_id`, the payment of that id: asked again under it,
			// the same one; under another, another payment, even of the same
			// amount to the same address while the first is under way.
			let payment_id = payment_id(&a["payment_id"])?;
			w.offboard_of(asset, of, &script, opt_asset(&a["fee_asset"])?, max_fee_ppm, shown, payment_id)
		},
		"offboards" => w.offboards(),
		// An order resting in the tree (`super::resting`): its terms as an
		// object, as an order placed on the chain names them.
		"order_rest_quote" => w.order_rest_quote(&rest_ask(a)?, opt_u64(&a["max_fee_ppm"], "the fee bound")?),
		"order_rest" => {
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.order_rest(&rest_ask(a)?, opt_u64(&a["max_fee_ppm"], "the fee bound")?, shown)
		},
		"order_resting" => {
			let ids: Vec<String> = a["orders"].as_array().into_iter().flatten().filter_map(|o| o.as_str().map(String::from)).collect();
			w.resting_orders(&ids, a["brief"].as_bool() == Some(true))
		},
		"order_fill_resting_quote" => w.order_fill_resting_quote(req_str(&a["order"], "the order")?, opt_u64(&a["amount"], "the amount")?),
		"order_fill_resting" => {
			// With `shown`, the fill is of the order as the quote served it,
			// and goes ahead only on the fill, price, fee and coins it showed.
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.order_fill_resting(req_str(&a["order"], "the order")?, opt_u64(&a["amount"], "the amount")?, shown)
		},
		"order_cancel_resting_quote" => w.order_cancel_resting_quote(req_str(&a["order"], "the order")?),
		"order_cancel_resting" => {
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.order_cancel_resting(req_str(&a["order"], "the order")?, shown)
		},
		// A refresh that keeps the order: a fresh coin in a round, the same
		// id, terms and amount.
		"order_refresh_resting_quote" => w.order_refresh_resting_quote(req_str(&a["order"], "the order")?,
			opt_u64(&a["max_fee_ppm"], "the fee bound")?),
		"order_refresh_resting" => {
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			w.order_refresh_resting(req_str(&a["order"], "the order")?, opt_u64(&a["max_fee_ppm"], "the fee bound")?, shown)
		},
		// An in-tree swap of two assets with another wallet: the maker
		// offers (its coins held, nothing signed), the taker reads the offer
		// and accepts it (signing its side), the maker completes it (signing
		// its side; the server co-signs). With `shown`, an acceptance goes
		// ahead only on the terms a `swap_read` showed.
		"swap_offer" => {
			let give = opt_u64(&a["give"], "what the wallet gives")?.ok_or_else(|| Error::Parse("what the wallet gives is missing".into()))?;
			let want = opt_u64(&a["want"], "what the wallet wants")?.ok_or_else(|| Error::Parse("what the wallet wants is missing".into()))?;
			let (give_asset, want_asset) = (asset(req_str(&a["give_asset"], "the asset given")?)?, asset(req_str(&a["want_asset"], "the asset wanted")?)?);
			// `leaves`: the coins to pay from, none but those.
			w.paying_from(&leaves(a)?, |w| w.swap_offer(give_asset, give, want_asset, want))
		},
		"swap_read" => w.swap_read(req_str(&a["offer"], "the offer")?, a["accept_near_deadline"].as_bool().unwrap_or(false)),
		"swap_accept" => {
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			// Only a build for the test of the shaped refusal reads this, and
			// only when the call names it.
			#[cfg(feature = "shape-probe")]
			if let Some(off) = a["shape_off_by"].as_i64() {
				return w.swap_accept_shaped_off(req_str(&a["offer"], "the offer")?, a["accept_near_deadline"].as_bool().unwrap_or(false), shown, off);
			}
			w.swap_accept_shown(req_str(&a["offer"], "the offer")?, a["accept_near_deadline"].as_bool().unwrap_or(false), shown)
		},
		"swap_complete" => w.swap_complete(req_str(&a["accept"], "the acceptance")?, a["accept_near_deadline"].as_bool().unwrap_or(false)),
		"swap_cancel" => w.swap_cancel(req_str(&a["swap"], "the swap")?),
		"swaps" => {
			let ids: Option<Vec<String>> = a["swaps"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect());
			w.swaps_listed(ids.as_deref(), a["open"].as_bool() == Some(true))
		},
		"order_refund" => w.order_refund(req_str(&a["order"], "the order")?, opt_asset(&a["fee_asset"])?),
		// A swap of BTC in a Bitcoin ark for an asset here (`super::btc_swap`):
		// `bitcoin` is what the program that runs Bark hands in (`ark_info`,
		// `fee`, `invoice`), and `btc_swap_follow` says what Bark must run
		// next, whose outcome `btc_swap_bitcoin` takes.
		"btc_swap_offer" => {
			let atoms = opt_u64(&a["atoms"], "the atoms")?.ok_or_else(|| Error::Parse("the atoms are missing".into()))?;
			let sats = opt_u64(&a["sats"], "the satoshis")?.ok_or_else(|| Error::Parse("the satoshis are missing".into()))?;
			w.btc_swap_offer(req_str(&a["gives"], "what the maker gives")?, asset(req_str(&a["asset"], "the asset")?)?, atoms, sats,
				opt_u64(&a["lapse_seconds"], "the lapse")?.unwrap_or(1800), &a["bitcoin"])
		},
		"btc_swap_read" => w.btc_swap_read(req_str(&a["offer"], "the offer")?, &a["bitcoin"]),
		"btc_swap_take" => w.btc_swap_take(req_str(&a["offer"], "the offer")?, &a["bitcoin"]),
		"btc_swap_complete" => w.btc_swap_complete(req_str(&a["take"], "the take")?, &a["bitcoin"]),
		"btc_swap_follow" => Ok(Value::Array(w.btc_swap_follow(a["swap"].as_str().filter(|s| !s.is_empty()), &a["bitcoin"])?)),
		"btc_swap_bitcoin" => w.btc_swap_bitcoin(req_str(&a["swap"], "the swap")?, &a["result"]),
		"btc_swaps" => w.btc_swaps(),
		"btc_swap_cancel" => w.btc_swap_cancel(req_str(&a["swap"], "the swap")?),
		// Payments over Lightning, in and out of the tree, as `arca lightning`
		// makes them: `lightning_pay_quote` says what a payment takes, and
		// `lightning_pay` with `shown` goes ahead only on it; a receive under
		// a hash the wallet did not make (`hash`) is claimed once its
		// preimage is handed in, and `lightning_receive_ready` says when its
		// leaf is held for good enough to pay that preimage's price. `sync`
		// moves both on.
		// `timeout`: the median time the payment's lock ends at; a payment
		// that names one is quoted with it, since the coins a lock may take
		// are those that outlive it.
		"lightning_pay_quote" => {
			let (invoice, from, bound) = (req_str(&a["invoice"], "the invoice")?, opt_asset(&a["asset"])?, opt_u64(&a["max_fee_ppm"], "the fee bound")?);
			let timeout = timeout_of(a)?;
			w.paying_from(&leaves(a)?, |w| w.lightning_pay_quote_until(invoice, from, bound, timeout))
		},
		"lightning_pay" => {
			let timeout = timeout_of(a)?;
			let shown = Some(&a["shown"]).filter(|v| !v.is_null());
			let (invoice, from, bound) = (req_str(&a["invoice"], "the invoice")?, opt_asset(&a["asset"])?, opt_u64(&a["max_fee_ppm"], "the fee bound")?);
			w.paying_from(&leaves(a)?, |w| w.lightning_pay_shown(invoice, from, bound, timeout, shown))
		},
		"lightning_payments" => w.lightning_payments(),
		"lightning_receive_quote" => w.lightning_receive_quote(asset(req_str(&a["asset"], "the asset")?)?,
			opt_u64(&a["amount"], "the amount")?.ok_or_else(|| Error::Parse("the amount is missing".into()))?,
			opt_u64(&a["max_fee_ppm"], "the fee bound")?),
		"lightning_receive" => {
			let hash = a["hash"].as_str().filter(|h| !h.is_empty()).map(|h| super::chain::unhex32(&h.to_lowercase())).transpose()?;
			w.lightning_receive_under(asset(req_str(&a["asset"], "the asset")?)?,
				opt_u64(&a["amount"], "the amount")?.ok_or_else(|| Error::Parse("the amount is missing".into()))?,
				a["description"].as_str(), opt_u64(&a["max_fee_ppm"], "the fee bound")?, hash)
		},
		"lightning_receive_preimage" => w.lightning_receive_preimage(&req_str(&a["hash"], "the hash")?.to_lowercase(),
			&super::chain::unhex32(req_str(&a["preimage"], "the preimage")?)?),
		"lightning_receive_ready" => w.lightning_receive_ready(&req_str(&a["hash"], "the hash")?.to_lowercase(),
			opt_u64(&a["need_seconds"], "the seconds needed")?.ok_or_else(|| Error::Parse("the seconds needed are missing".into()))?),
		"lightning_receives" => w.lightning_receives(),
		"lightning_lookup" => w.lightning_lookup(&super::chain::hex(&super::chain::unhex32(req_str(&a["hash"], "the hash")?)?)),
		"lightning_post_preimage" => w.lightning_post_preimage(&req_str(&a["hash"], "the hash")?.to_lowercase(),
			&super::chain::unhex32(req_str(&a["preimage"], "the preimage")?)?),
		// Locks between two holders (`super::lock`).
		"lock_request" => w.lock_request(asset(req_str(&a["asset"], "the asset")?)?,
			opt_u64(&a["amount"], "the amount")?.ok_or_else(|| Error::Parse("the amount is missing".into()))?,
			super::chain::unhex32(req_str(&a["hash"], "the hash")?)?,
			opt_u64(&a["min_timeout"], "the earliest timeout")?.map(|t| u32::try_from(t).unwrap_or(u32::MAX))),
		"lock_to" => {
			let t = opt_u64(&a["timeout"], "the timeout")?.ok_or_else(|| Error::Parse("the timeout is missing".into()))?;
			w.lock_to(&a["request"], u32::try_from(t).map_err(|_| Error::Parse("a timeout past 2106".into()))?)
		},
		"lock_ready" => w.lock_ready(&req_str(&a["hash"], "the hash")?.to_lowercase(),
			opt_u64(&a["need_seconds"], "the seconds needed")?.ok_or_else(|| Error::Parse("the seconds needed are missing".into()))?),
		"lock_claim" => w.lock_claim(&req_str(&a["hash"], "the hash")?.to_lowercase(),
			super::chain::unhex32(req_str(&a["preimage"], "the preimage")?)?),
		"lock_refund" => w.lock_refund(&req_str(&a["hash"], "the hash")?.to_lowercase()),
		"lock_paid" => w.lock_paid(&req_str(&a["hash"], "the hash")?.to_lowercase()),
		"lock_unpaid" => w.lock_unpaid(&req_str(&a["hash"], "the hash")?.to_lowercase()),
		"lock_preimage" => w.lock_preimage_known(&req_str(&a["hash"], "the hash")?.to_lowercase(),
			super::chain::unhex32(req_str(&a["preimage"], "the preimage")?)?),
		"lock_status" => w.lock_status(&req_str(&a["hash"], "the hash")?.to_lowercase()),
		"locks" => w.locks(),
		"distribute_quote" => {
			let (asset, claims) = distribution_of(w, a)?;
			w.distribute_quote(asset, &claims)
		},
		"distribute" => {
			let (asset, claims) = distribution_of(w, a)?;
			let return_to = match a["return_address"].as_str().filter(|s| !s.is_empty()) {
				Some(r) => Some(w.chain.script_of(r)?),
				None => None,
			};
			let deadline = opt_u64(&a["deadline"], "the deadline")?.map(|t| t.min(u32::MAX as u64) as u32);
			match opt_u64(&a["vest"], "the vest time")?.map(|t| t.min(u32::MAX as u64) as u32) {
				Some(v) => {
					let days = deadline.map(|d| d.saturating_sub(v) / 86_400);
					w.distribute_vesting(asset, &claims, return_to, opt_u64(&a["shown"], "the fee shown")?, v, days)
				},
				None => w.distribute_until(asset, &claims, return_to, opt_u64(&a["shown"], "the fee shown")?, deadline),
			}
		},
		"distributions" => w.distributions(),
		"claims" => w.claims(opt_u64(&a["scan"], "the keys to scan")?.map(|n| n.min(u32::MAX as u64) as u32)),
		"claim" => w.claim(&texts(&a["claims"], "the claims")?, opt_u64(&a["scan"], "the keys to scan")?.map(|n| n.min(u32::MAX as u64) as u32)),
		"plan_quote" | "plan" => {
			let leaves = texts(&a["leaves"], "the coins")?;
			let steps = opt_u64(&a["expiries"], "the expiries")?.map_or(super::plan::DEFAULT_STEPS, |n| n.min(64) as usize);
			let bound = opt_u64(&a["max_fee_ppm"], "the bound")?;
			if command == "plan" { w.plan(&leaves, steps, bound) } else { w.plan_quote(&leaves, steps, bound) }
		},
		"plans" => w.plans(),
		"owed" => w.owed(),
		"watchtowers" => w.watchtowers(),
		// `urls`: the watchtowers to deposit with (an empty list: none);
		// absent or null, the operator's list again.
		"set_watchtowers" => match &a["urls"] {
			Value::Null => w.set_watchtowers(None),
			v => w.set_watchtowers(Some(&texts(v, "the watchtowers")?)),
		},
		// `urls`: the watchtowers the program adds to the operator's by
		// default, while the user names none (an empty list: none).
		"set_default_watchtowers" => w.set_default_watchtowers(&texts(&a["urls"], "the watchtowers")?),
		"care" => {
			let steps = opt_u64(&a["expiries"], "the expiries")?.map_or(super::plan::DEFAULT_STEPS, |n| n.min(64) as usize);
			// Channels first: a coin a plan names is not put into a channel.
			let bound = opt_u64(&a["max_fee_ppm"], "the bound")?;
			let channels = match a["channels"].as_bool() {
				Some(true) => Some(w.care_channels(Some(bound.unwrap_or(super::plan::CARE_MAX_FEE_PPM)),
					&texts(&a["no_open"], "the assets to open no channel in")?)
					.unwrap_or_else(|e| json!({"error": e.to_string()}))),
				_ => None,
			};
			let mut v = w.care(opt_u64(&a["scan"], "the keys to scan")?.map(|n| n.min(u32::MAX as u64) as u32), steps,
				bound, opt_u64(&a["plan_within"], "the planning reach")?.map(|n| n.min(u32::MAX as u64) as u32))?;
			if let Some(c) = channels {
				v["channels"] = c;
			}
			Ok(v)
		},
		"plan_cancel" => w.plan_cancel(req_str(&a["plan"], "the plan")?),
		"plan_release" => {
			let leaves = texts(&a["leaves"], "the coins")?;
			w.plan_release(&leaves, opt_u64(&a["max_fee_ppm"], "the bound")?)
		},
		other => Err(Error::Refused(format!("no command {}", other))),
	}
}

fn asset(s: &str) -> Result<AssetId, Error> {
	AssetId::from_str(s).map_err(|e| Error::Parse(format!("the asset {}: {}", s, e)))
}

fn opt_asset(v: &Value) -> Result<Option<AssetId>, Error> {
	match v.as_str().filter(|s| !s.is_empty()) {
		Some(s) => asset(s).map(Some),
		None => Ok(None),
	}
}

fn opt_u64(v: &Value, what: &str) -> Result<Option<u64>, Error> {
	match v {
		Value::Null => Ok(None),
		Value::String(s) if s.is_empty() => Ok(None),
		Value::String(s) => s.parse().map(Some).map_err(|_| Error::Parse(format!("{}: {}", what, s))),
		Value::Number(n) => n.as_u64().map(Some).ok_or_else(|| Error::Parse(format!("{}: {}", what, n))),
		_ => Err(Error::Parse(format!("{}: {}", what, v))),
	}
}

/// The most something may be, a count of atoms as [`opt_u64`] reads it,
/// or none (nothing bounded) when left out or `null`. Unlike other
/// optional numbers, an empty one (or one of white space alone) is refused,
/// not read as none: a bound left empty by mistake would lift the bound
/// silently.
fn opt_most(v: &Value, what: &str) -> Result<Option<u64>, Error> {
	match v {
		Value::String(s) if s.trim().is_empty() => Err(Error::Parse(format!("{}: empty; leave it out for no bound", what))),
		v => opt_u64(v, what),
	}
}

/// An offboard's `payment_id`, as [`super::offboard::check_payment_id`]
/// takes it, or none. Unlike other optional arguments, an empty one (or one
/// of white space alone) is refused, not read as none: none asks for the
/// retry of an offboard of the same asset, amount and address, which an id
/// left empty by mistake would silently ask for.
fn payment_id(v: &Value) -> Result<Option<&str>, Error> {
	match v {
		Value::Null => Ok(None),
		Value::String(s) => super::offboard::check_payment_id(s).map(|_| Some(s.as_str())),
		other => Err(Error::Parse(format!("the payment id is not text: {}", other))),
	}
}

/// A resting order's terms, as an object: those of an order placed on the
/// chain, without a credit program (a resting order credits its own keys).
fn rest_ask(a: &Value) -> Result<super::resting::RestAsk, Error> {
	if a.get("maker_prog").is_some_and(|v| !v.is_null()) {
		return Err(Error::Parse("a resting order credits keys of the wallet's own, and names no maker_prog".into()));
	}
	let o = super::order::ask_of(a)?;
	Ok(super::resting::RestAsk { sell: o.sell, amount: o.amount, want: o.want, rate_num: o.rate_num, rate_den: o.rate_den,
		min_lot: o.min_lot, expiry: o.expiry })
}

fn req_str<'a>(v: &'a Value, what: &str) -> Result<&'a str, Error> {
	v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| Error::Parse(format!("{} is missing", what)))
}

/// The order a take names: the relay's JSON of it, as text or as an object.
fn order(a: &Value) -> Result<String, Error> {
	match &a["order"] {
		Value::String(s) if !s.is_empty() => Ok(s.clone()),
		Value::Object(_) => Ok(a["order"].to_string()),
		_ => Err(Error::Parse("the order is missing".into())),
	}
}

/// A list of texts, or none.
fn texts(v: &Value, what: &str) -> Result<Vec<String>, Error> {
	match v {
		Value::Null => Ok(vec![]),
		Value::Array(v) => v.iter().map(|l| l.as_str().map(String::from).ok_or_else(|| Error::Parse(format!("{}: an entry is not text", what))))
			.collect(),
		other => Err(Error::Parse(format!("{}: {}", what, other))),
	}
}

/// A list of coin ids, `what` naming it in a refusal.
fn strings(v: &Value, what: &str) -> Result<Vec<String>, Error> {
	match v {
		Value::Array(v) => v.iter().map(|l| l.as_str().map(String::from).ok_or_else(|| Error::Parse(format!("{}: a coin is not text", what)))).collect(),
		other => Err(Error::Parse(format!("{}: {}", what, other))),
	}
}

/// A payment's `timeout`, a median time.
fn timeout_of(a: &Value) -> Result<Option<u32>, Error> {
	opt_u64(&a["timeout"], "the timeout")?.map(|t| u32::try_from(t).map_err(|_| Error::Parse("the timeout".into()))).transpose()
}

fn leaves(a: &Value) -> Result<Vec<String>, Error> {
	match &a["leaves"] {
		Value::Null => Ok(vec![]),
		Value::Array(v) => v.iter().map(|l| l.as_str().map(String::from).ok_or_else(|| Error::Parse("a coin is not text".into()))).collect(),
		other => Err(Error::Parse(format!("the coins: {}", other))),
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn arguments_are_read_as_the_command_line_reads_them() {
		assert_eq!(opt_u64(&json!("2000000"), "the amount").unwrap(), Some(2_000_000));
		assert_eq!(opt_u64(&json!(5), "the amount").unwrap(), Some(5));
		assert_eq!(opt_u64(&json!(""), "the amount").unwrap(), None);
		assert_eq!(opt_u64(&Value::Null, "the amount").unwrap(), None);
		assert_eq!(opt_u64(&json!("-1"), "the amount").unwrap_err().to_string(), "cannot parse the amount: -1");
		assert_eq!(req_str(&json!(""), "the coin").unwrap_err().to_string(), "cannot parse the coin is missing");
		assert_eq!(leaves(&json!({"leaves": ["a", "b"]})).unwrap(), vec!["a".to_string(), "b".to_string()]);
		assert!(leaves(&json!({"leaves": [1]})).is_err());
		assert!(opt_asset(&json!("zz")).is_err());
		// A take's order: the relay's JSON, as text or as an object.
		assert_eq!(order(&json!({"order": "{\"covenant_txid\": \"a\"}"})).unwrap(), "{\"covenant_txid\": \"a\"}");
		assert_eq!(order(&json!({"order": {"covenant_txid": "a"}})).unwrap(), "{\"covenant_txid\":\"a\"}");
		assert_eq!(order(&json!({})).unwrap_err().to_string(), "cannot parse the order is missing");
	}

	/// arca #688: an offboard's payment id, or none; an empty one, or one of
	/// white space alone, is refused (none asks for the retry of the same
	/// asset, amount and address), as is one longer than the bound, not
	/// text, or holding a control character.
	#[test]
	fn a_payment_id_is_text_of_at_most_its_bound() {
		use super::super::offboard::MAX_PAYMENT_ID;
		assert_eq!(payment_id(&Value::Null).unwrap(), None);
		assert_eq!(payment_id(&json!("invoice 42")).unwrap(), Some("invoice 42"));
		let most = "x".repeat(MAX_PAYMENT_ID);
		assert_eq!(payment_id(&json!(most)).unwrap(), Some(most.as_str()));
		assert!(payment_id(&json!("")).unwrap_err().to_string().contains("the payment id is empty"));
		for blank in [" ", "   ", "\u{a0}", "\u{3000}\u{2003}"] {
			assert_eq!(payment_id(&json!(blank)).unwrap_err().to_string(), "cannot parse the payment id is empty or white space alone: name \
				one, or name none to have the same asset, amount and address taken as the same payment", "{:?}", blank);
		}
		// White space around an id is part of it, compared exactly.
		assert_eq!(payment_id(&json!(" a ")).unwrap(), Some(" a "));
		assert_eq!(payment_id(&json!("x".repeat(MAX_PAYMENT_ID + 1))).unwrap_err().to_string(),
			format!("cannot parse the payment id is {} bytes, more than the {} an offboard takes", MAX_PAYMENT_ID + 1, MAX_PAYMENT_ID));
		// Bytes, not characters: 65 two-byte characters are 130 bytes.
		assert!(payment_id(&json!("é".repeat(65))).is_err());
		assert!(payment_id(&json!("é".repeat(64))).is_ok());
		assert_eq!(payment_id(&json!("a\u{0}b")).unwrap_err().to_string(), "cannot parse the payment id holds a control character");
		assert!(payment_id(&json!("a\nb")).is_err());
		assert_eq!(payment_id(&json!(42)).unwrap_err().to_string(), "cannot parse the payment id is not text: 42");
		assert!(payment_id(&json!(["a"])).is_err());
		assert!(payment_id(&json!({"id": "a"})).is_err());
	}

	#[test]
	fn speed_up_rejects_empty_fee_bounds() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, _, _, _, dir) = super::super::pay::tests::send_fixture("speed-up-bound");
		for value in [json!(""), json!("   ")] {
			let args = json!({"txid": "00".repeat(32), "max_fee": value});
			assert!(matches!(command_of(&mut w, "speed_up", &args), Err(Error::Parse(_))));
		}
		for (mut args, expected) in [(json!({}), None), (json!({"max_fee": null}), None),
			(json!({"max_fee": "0"}), Some(0)), (json!({"max_fee": 0}), Some(0))] {
			assert_eq!(opt_most(&args["max_fee"], "the most it may pay").unwrap(), expected);
			args["txid"] = json!("00".repeat(32));
			assert!(!matches!(command_of(&mut w, "speed_up", &args), Err(Error::Parse(_))));
		}
		drop(w);
		let _ = std::fs::remove_dir_all(dir);
	}

	/// web wallet #750: `send`'s `max_fee` is a count of atoms, as text or a
	/// number, and its `shown` a `send_quote`'s answer; anything else is
	/// unreadable, refused before the payment is planned, an empty bound
	/// too (it would lift the bound). A bound of 0, as text or a number, is
	/// held to: the payment, whose fee is above it, is refused on it. Left
	/// out or `null`, there is no bound, and the payment is made. (The
	/// command is run by [`command_of`], as [`run`] runs it after its start,
	/// whose re-check would hold the fixture's coin back. That a bound is
	/// held to is `pay`'s test of [`Wallet::send_shown`].)
	#[test]
	fn a_sends_bound_is_read_as_atoms_and_what_it_showed_as_a_quote() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, asset, req, asked, dir) = super::super::pay::tests::send_fixture("command-send-bound");
		let args = |extra: Value| {
			let mut a = json!({"request": req, "amount": "50000", "asset": asset.to_string()});
			for (k, v) in extra.as_object().unwrap() {
				a[k] = v.clone();
			}
			a
		};
		let cosigned = || asked.lock().unwrap().iter().filter(|p| p.starts_with("/v1/cosign_transfer")).count();
		assert_eq!(opt_most(&json!("0"), "x").unwrap(), Some(0));
		assert_eq!(opt_most(&json!(0), "x").unwrap(), Some(0));
		assert_eq!(opt_most(&json!("1200"), "x").unwrap(), Some(1200));
		assert_eq!(opt_most(&Value::Null, "x").unwrap(), None);
		for (extra, said) in [
			(json!({"max_fee": "-1"}), "cannot parse the most the fee may be: -1"),
			(json!({"max_fee": "ten"}), "cannot parse the most the fee may be: ten"),
			(json!({"max_fee": 1.5}), "cannot parse the most the fee may be: 1.5"),
			(json!({"max_fee": -1}), "cannot parse the most the fee may be: -1"),
			(json!({"max_fee": true}), "cannot parse the most the fee may be: true"),
			(json!({"max_fee": ""}), "cannot parse the most the fee may be: empty; leave it out for no bound"),
			(json!({"max_fee": "  "}), "cannot parse the most the fee may be: empty; leave it out for no bound"),
			(json!({"shown": "a quote"}), "cannot parse the payment shown: a send_quote's answer, naming its route and fee, not \"a quote\""),
			(json!({"shown": ""}), "cannot parse the payment shown: a send_quote's answer, naming its route and fee, not \"\""),
			(json!({"shown": {"fee": "10"}, "max_fee": "10"}),
				"cannot parse the payment shown: a send_quote's answer, naming its route and fee, not {\"fee\":\"10\"}"),
		] {
			let e = command_of(&mut w, "send", &args(extra)).unwrap_err();
			assert!(matches!(e, Error::Parse(_)), "{:?}", e);
			assert_eq!(e.to_string(), said);
		}
		for bound in [json!("0"), json!(0)] {
			let e = command_of(&mut w, "send", &args(json!({"max_fee": bound}))).unwrap_err();
			assert!(matches!(e, Error::Refused(_)), "{:?}", e);
			assert!(e.to_string().ends_with(&format!(" of asset {}, above the 0 allowed; no payment is signed", asset)), "{}", e);
		}
		assert_eq!(cosigned(), 0);
		let v = command_of(&mut w, "send", &args(json!({"max_fee": Value::Null}))).unwrap();
		assert_eq!(v["route"], json!("leaf"), "{}", v);
		assert_eq!(cosigned(), 1);
		let _ = std::fs::remove_dir_all(&dir);
	}

	#[test]
	fn a_configuration_takes_the_specification_delays_unless_given() {
		let c = config(&json!({"server": "http://s", "node_url": "http://n"})).unwrap();
		let spec = Config::spec_delays("http://s", "http://n");
		assert_eq!((c.exit_delay_units, c.min_exit_delay_units, c.max_exit_delay_units),
			(spec.exit_delay_units, spec.min_exit_delay_units, spec.max_exit_delay_units));
		assert_eq!(c.node_password, None);
		let c = config(&json!({"server": "http://s", "node_url": "http://n", "exit_delay_units": "3"})).unwrap();
		assert_eq!(c.exit_delay_units, 3);
		assert_eq!(config(&json!({"node_url": "http://n"})).unwrap_err().to_string(), "cannot parse the server is missing");
		assert_eq!(config(&json!({"server": "s", "node_url": "n", "exit_delay_units": 70000})).unwrap_err().to_string(),
			"refused: exit_delay_units is out of range");
		assert_eq!(config(&json!({"server": "https://s", "from_registry": "ab", "registry": "https://r", "node_url": "n"})).unwrap_err()
			.to_string(), "cannot parse the server and from_registry: name one");
		assert_eq!(config(&json!({"from_registry": "ab", "node_url": "n"})).unwrap_err().to_string(), "cannot parse the registry is missing");
		assert!(c.expect.is_none());
	}

	#[test]
	fn a_refusal_carries_the_servers_code() {
		let e = Error::Server { call: "cosign_transfer".into(), status: 409, code: "key_reused".into(), message: "m".into() };
		let r = refusal(&e);
		assert_eq!(r["error"]["kind"], "server_refused");
		assert_eq!(r["error"]["code"], "key_reused");
		assert_eq!(r["error"]["status"], 409);
		assert_eq!(r["error"]["message"], "the server refused cosign_transfer (409 key_reused): m");
		assert_eq!(refusal(&Error::Refused("no".into())), json!({"error": {"kind": "refused", "message": "refused: no"}}));
		// Short of what it pays, nothing more on its way: the most it pays now, as a figure.
		let m = Error::Short { asset: "aa".into(), most: 1234, all: Some(2234), live: Some(1500), message: "short".into() };
		assert_eq!(refusal(&m), json!({"error": {"kind": "refused", "message": "refused: short", "asset": "aa", "most": "1234", "all": "2234", "live": "1500"}}));
		let m = Error::Short { asset: "aa".into(), most: 1234, all: None, live: None, message: "short".into() };
		assert_eq!(refusal(&m), json!({"error": {"kind": "refused", "message": "refused: short", "asset": "aa", "most": "1234"}}));
		let p = Error::Planned { asset: "aa".into(), release: vec!["c1".into(), "c2".into()], message: "short".into() };
		assert_eq!(refusal(&p), json!({"error": {"kind": "planned", "message": "refused: short", "asset": "aa", "release": ["c1", "c2"]}}));
		let c = Error::InChannel { asset: "aa".into(), close: vec!["ch1".into()], side: 7, most: None, fee: None, message: "short".into() };
		assert_eq!(refusal(&c), json!({"error": {"kind": "in_channel", "message": "refused: short", "asset": "aa", "close": ["ch1"], "side": "7"}}));
		let c = Error::InChannel { asset: "aa".into(), close: vec!["ch1".into()], side: 7, most: Some(9), fee: Some(3), message: "short".into() };
		assert_eq!(refusal(&c), json!({"error": {"kind": "in_channel", "message": "refused: short", "asset": "aa", "close": ["ch1"], "side": "7",
			"most": "9", "fee": "3"}}));
		// A trade refused after the wallet paid itself its coin: what that payment cost, to count as paid.
		let sh = Error::Shaped { asset: "aa".into(), fee: 480, message: "shaped".into() };
		assert_eq!(refusal(&sh), json!({"error": {"kind": "shaped", "message": "refused: shaped", "asset": "aa", "fee": "480"}}));
		// A completion the operator refused: the swap, its code, and whose coin it named.
		let s = Error::SwapRefused { swap: "ab".into(), status: 409, code: "double_spend".into(), coin: Some("cd".into()), whose: Some("taker"),
			message: "leaf cd is already spent".into() };
		assert_eq!(refusal(&s), json!({"error": {"kind": "swap_refused", "code": "double_spend", "status": 409, "swap": "ab", "coin": "cd",
			"whose": "taker", "message": "refused: the operator refused the swap's completion (409 double_spend): leaf cd is already spent; the \
			offer is withdrawn"}}));
	}

	#[test]
	fn a_store_is_named_after_the_mailbox_key() {
		let m = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let a = store_name(m).unwrap();
		assert_eq!(a, store_name(&format!("  {}\n", m)).unwrap());
		assert!(a.starts_with("arca-") && a.ends_with(".sqlite") && a.len() == "arca-.sqlite".len() + 16);
		assert_ne!(a, store_name("legal winner thank year wave sausage worth useful legal winner thank yellow").unwrap());
	}
}

/// A distribution's asset and claims from a command's arguments: `asset`,
/// and `claims`, each `{key, amount}`, the key 64 hex digits (x-only), 66 (a
/// compressed public key) or a taproot address.
fn distribution_of(w: &Wallet, a: &Value) -> Result<(AssetId, Vec<(elements::secp256k1_zkp::XOnlyPublicKey, u64)>), Error> {
	let asset = asset(req_str(&a["asset"], "the asset")?)?;
	let list = a["claims"].as_array().ok_or_else(|| Error::Parse("the claims: a list of {key, amount}".into()))?;
	let mut claims = Vec::with_capacity(list.len());
	for c in list {
		let key = super::claim::named_key(req_str(&c["key"], "a claim's key")?, &w.chain)?;
		let amount = opt_u64(&c["amount"], "a claim's amount")?.ok_or_else(|| Error::Parse("a claim names no amount".into()))?;
		claims.push((key, amount));
	}
	Ok((asset, claims))
}
