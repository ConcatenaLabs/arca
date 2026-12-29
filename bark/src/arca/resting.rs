//! Resting orders in the tree: an `order-3` leaf ([`arca_covenant::order`])
//! the wallet rests and then leaves, which takers fill in the tree while it
//! is away, under the operator's signature alone.
//!
//! **Resting.** [`Wallet::order_rest`] gives up leaves of the asset the order
//! sells in a participation that wants one `order-3` leaf of exactly the
//! order's amount (and a change leaf where the coins hold more). It gives up
//! the coins that leave the least change ([`least_change`]): the operator
//! fronts every coin a round makes until the old ones come back, so a maker
//! that rests a ladder from one large coin would have it fronted again, whole,
//! at every level it rests, where a cancelled order's own coin rests the order
//! again with none. The leaf's
//! terms are SeqDEX's (the asset it is paid in, the rate, the lot), the
//! order it lands as on the chain (its fills on the chain pay the order key's
//! output, which the wallet scans, and its REFUND key is the order key), and
//! four credit keys of the wallet's, one for each fill along its lineage.
//! The wallet checks the leaf its round makes against exactly those terms
//! before it signs a forfeit. Once the participation is released, `sync`
//! publishes the order to the operator ([`Wallet::progress_resting`]): the
//! coin's record, the nonces of its credit keys and the wallet's mailbox,
//! signed by the leaf's key. The wallet can then stop.
//!
//! **Fills.** Each fill spends the order's coin by its fill path, under the
//! operator's signature over its outputs, which the leaf's program holds to
//! the terms: the maker's credit (a `vtxo-1` leaf under the next credit key,
//! paying at least the price) and, for a part fill, the order resting again
//! under a new salt and the same leaf key. Both come to the wallet's mailbox,
//! and `sync` takes them up: the credit under its credit key's nonce, the
//! remainder under the order's own, the coin it spent marked filled. Where
//! the order's coin rests on a lowest node with RECLAIM-D, `sync` then signs
//! its delegation into the fill, from the coin it took and the taker's leaves
//! the operator names, so that the node comes back once the fill's coins are
//! refreshed. The order resting again carries the order's key, which has
//! delegated, so the wallet never signs a release by it.
//!
//! **Taking.** [`Wallet::order_fill_resting`] fills another maker's order:
//! it reads the order (`order_state`), checks the coin it rests at against
//! its round before signing anything, and gives up coins of the asset the
//! order is paid in, each expiring no earlier than the order's coin (the
//! operator refuses others), through checkpoints into the credit, the
//! remainder, a leaf of what it takes and its change.
//!
//! **Depth.** Each fill puts what rests one reassignment deeper, and the
//! operator co-signs nothing past its depth limit (`info.depth_limit`). A
//! cancel is one reassignment more, so a part fill is offered and co-signed
//! only while what rests stays short of the limit: once it would land there,
//! a taker is offered the whole remainder, never a part, and the order can
//! always be cancelled.
//!
//! **Refresh.** [`Wallet::order_refresh_resting`] gives the order a fresh
//! coin in the operator's next round and keeps it: a participation gives up
//! the coin it rests at (and, for the round's fee, another coin of the asset
//! it sells, so the order keeps its whole amount) for an `order-3` leaf of
//! the same order (the same landed terms, so the same pair, rate, lot,
//! expiry and landing, and the same amount) under a new leaf key and four new
//! credit keys. Once the round is final `sync` publishes the new coin, and the
//! operator, which sees the participation gave up the order's coin, has the
//! order go on there under the same id: a round's leaf again, four fills
//! ahead of it. A round that never runs gives the coin back, and the order
//! rests where it was. A round that leaves the chain for good after the
//! forfeit was handed over leaves the order `lost`: the operator co-signs
//! nothing of it any more, and its value is whole in the coin the refresh
//! gave up, which comes home by its exit; the wallet names that coin. A maker's upkeep refreshes an order whose coin is
//! within two reassignments of the limit, or whose credit keys are used.
//!
//! **Cancel and home.** The maker cancels by spending the order's current
//! coin into a leaf of its own ([`Wallet::order_cancel_resting`]). An order's
//! coin is never paid on, nor refreshed but by naming it: a named refresh
//! ([`Wallet::order_refresh_resting`]) keeps the order, a plain refresh of
//! the coin (`refresh --leaf <coin>`) cancels it into a leaf of the wallet's
//! own, paying the round's fee from the coin. That is the way out for an
//! order at the depth limit whose kept refresh finds no other coin for its
//! fee: the operator co-signs no cancel of it out of a round there.
//! Brought on the chain (`exit`), it comes home by its landing: after its
//! exit delay the whole of it becomes SeqDEX's own order for the same terms,
//! which any taker fills on the chain.

use std::collections::BTreeSet;
use std::str::FromStr;

use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, OutPoint};
use serde_json::{json, Value};

use arca_covenant::order::{publish_digest, OrderLeafTerms, OrderPolicy, OrderTerms, SeqdexOrder, CREDIT_KEYS};
use arca_covenant::record_json::{order_terms_from_json, order_terms_json};
use arca_covenant::script::sha256;
use arca_covenant::spend::{FeeSource, Pair, Rebindable};
use arca_covenant::{CoinRecord, ExplicitOutput, LeafId, NewLeaf, RelativeTime, Template, TransferPlan, ValidInput};

use super::chain::{hex, unhex, unhex32};
use super::client::{key_proof_digest, participation_id, Wanted};
use super::keys::ORDERS;
use super::pay::{In, Margins};
use super::round::{fee_within, refresh_fee, schedule_of, DEFAULT_MAX_FEE_PPM};
use super::store::{CoinRow, RestingRow};
use super::wallet::{sign, Wallet};
use super::{random32, Error};

/// The most orders one `order_state` read may name: the operator refuses a
/// read of more.
pub const ORDERS_PER_READ: usize = 100;

/// The orders of `ask`, each once, in reads of at most [`ORDERS_PER_READ`].
fn order_state_reads(ask: &[String]) -> Vec<Vec<String>> {
	let mut seen = BTreeSet::new();
	let once: Vec<String> = ask.iter().filter(|o| seen.insert(o.to_ascii_lowercase())).cloned().collect();
	once.chunks(ORDERS_PER_READ).map(|c| c.to_vec()).collect()
}

/// How long, beyond the operator's order margin, an order's REFUND must lie
/// ahead when it is rested: an hour, for its round and its forfeits. The
/// operator co-signs no fill within the margin of an order's REFUND.
pub const REST_MARGIN_SECONDS: u32 = 3_600;

/// The least lock read as a median time.
const TIME_LOCKS_FROM: u32 = 500_000_000;

/// The meta key of the fills the wallet sent and has no answer to yet.
pub(crate) const PENDING_FILLS: &str = "resting_fills_pending";

/// The meta key of the wallet's order coins whose delegation into the fill
/// that spent them is done.
const FILLS_DELEGATED: &str = "resting_fills_delegated";

/// The meta key of the refreshes of resting orders under way: for each
/// order (its row's id), the participation that refreshes it, the coin it
/// gives up, and the new coin's leaf nonce and credit nonces.
pub(crate) const REFRESHES: &str = "resting_refreshes";

/// How close to the operator's depth limit an order's coin may come before a
/// maker's upkeep refreshes it: two reassignments, as for its other coins.
pub const REFRESH_WITHIN_HOPS: usize = 2;

/// Whether a resting order at a coin `hops` reassignments from a round,
/// with `fills_left` fills before its credit keys are used, is due for a
/// refresh: within [`REFRESH_WITHIN_HOPS`] of the operator's `depth_limit`,
/// or with no fill left.
pub fn order_refresh_due(hops: usize, fills_left: usize, depth_limit: Option<usize>) -> bool {
	fills_left == 0 || depth_limit.is_some_and(|l| hops + REFRESH_WITHIN_HOPS >= l)
}

/// Whether a fill that leaves part of an order resting, made from the order
/// coin `order_hops` deep with taker coins at most `taker_hops` deep, keeps
/// what rests short of the operator's `depth_limit`, so it can still be
/// cancelled: the operator co-signs a part fill only then.
pub fn part_fill_allowed(order_hops: usize, taker_hops: usize, depth_limit: Option<usize>) -> bool {
	depth_limit.is_none_or(|l| 1 + order_hops.max(taker_hops) < l)
}

/// A refresh of a resting order the wallet would make.
struct OrderRefresh {
	row: RestingRow,
	order_coin: In,
	policy: OrderPolicy,
	others: Vec<In>,
	fee: u64,
	change: u64,
}

/// What a maker asks: rest `amount` of `sell` for `want`, `rate_num` atoms of
/// `want` for every `rate_den` atoms of `sell` (each fill's price rounded
/// up), in fills of at least `min_lot`, its landed order refundable once the
/// chain's median time passes `expiry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestAsk {
	pub sell: AssetId,
	pub amount: u64,
	pub want: AssetId,
	pub rate_num: u64,
	pub rate_den: u64,
	pub min_lot: u64,
	pub expiry: u32,
}

struct RestPlan {
	coins: Vec<In>,
	fee: u64,
	change: u64,
}

/// The coins to give up for an order of `amount`, as indices into `coins`
/// (each its value and its refresh fee), in their order there: of the sets of
/// at most `max` coins that hold the amount and their fees with no change or
/// change of at least `min`, the one leaving the least change, then the one
/// of fewest coins. `walked` is the set the wallet's own walk found, the first
/// `walked` coins, which is a candidate too. Candidates: each coin alone, each
/// pair (up to 256 coins), the walk, and the largest coins first with the last
/// of them swapped for the smallest coin that still covers. None when none
/// holds enough.
pub(crate) fn least_change(coins: &[(u64, u64)], amount: u64, min: u64, max: usize, walked: usize) -> Option<Vec<usize>> {
	let change = |set: &[usize]| -> Option<u64> {
		if set.is_empty() || set.len() > max {
			return None;
		}
		let total: u64 = set.iter().map(|&i| coins[i].0).fold(0u64, |a, v| a.saturating_add(v));
		let fee: u64 = set.iter().map(|&i| coins[i].1).fold(0u64, |a, v| a.saturating_add(v));
		total.checked_sub(amount.saturating_add(fee)).filter(|c| *c == 0 || *c >= min)
	};
	let mut best: Option<(u64, usize, Vec<usize>)> = None;
	let mut offer = |mut set: Vec<usize>| {
		set.sort_unstable();
		set.dedup();
		if let Some(c) = change(&set) {
			if best.as_ref().is_none_or(|(bc, bn, bs)| (c, set.len(), &set) < (*bc, *bn, bs)) {
				best = Some((c, set.len(), set));
			}
		}
	};
	offer((0..walked.min(coins.len())).collect());
	for i in 0..coins.len() {
		offer(vec![i]);
	}
	if coins.len() <= 256 {
		for i in 0..coins.len() {
			for j in i + 1..coins.len() {
				offer(vec![i, j]);
			}
		}
	}
	let mut by_value: Vec<usize> = (0..coins.len()).collect();
	by_value.sort_by(|&x, &y| coins[y].0.cmp(&coins[x].0).then(x.cmp(&y)));
	let mut set = vec![];
	for &i in by_value.iter().take(max) {
		set.push(i);
		if change(&set).is_some() {
			break;
		}
	}
	if change(&set).is_some() {
		let last = set.pop().expect("a set that covers is not empty");
		let swap = by_value.iter().rev().copied().filter(|i| !set.contains(i))
			.find(|&i| { let mut t = set.clone(); t.push(i); change(&t).is_some() }).unwrap_or(last);
		set.push(swap);
		offer(set);
	}
	best.map(|(_, _, s)| s)
}

/// Whether `row` is a resting order's coin (an `order-3` leaf, or an `order-2` leaf from before it): such a coin
/// is the order, and is spent only by a fill, a cancel or its landing.
pub(crate) fn is_order_coin(row: &CoinRow) -> bool {
	CoinRecord::from_bytes(&row.record).ok().and_then(|r| r.order_policy()).is_some()
}

fn parse_key(v: &Value, what: &str) -> Result<XOnlyPublicKey, Error> {
	XOnlyPublicKey::from_slice(&unhex(v.as_str().unwrap_or(""))?).map_err(|e| Error::Parse(format!("{}: {}", what, e)))
}

impl Wallet {
	/// What resting `ask` would cost, before anything is signed or asked of
	/// the operator but its published fees: the coins given up, the fee (each
	/// coin's refresh fee), the change and the order's full price. Refuses
	/// what [`Self::order_rest`] refuses for the same reason.
	pub fn order_rest_quote(&mut self, ask: &RestAsk, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let _quote = self.quoting();
		let info = self.server_info()?;
		let q = self.rest_plan(&info, ask, max_fee_ppm).map(|(q, _)| q);
		self.quoted(q)
	}

	fn rest_plan(&mut self, info: &Value, ask: &RestAsk, max_fee_ppm: Option<u64>) -> Result<(Value, RestPlan), Error> {
		let (a, b) = (ask.sell, ask.want);
		// The operator holds no resting order in a supervised asset: the
		// order's leaf, and the credits its fills make, pay keys a freeze
		// cannot follow. Refused here, before anything moves.
		for x in [a, b] {
			if self.landing_rule(info, x)?.is_some() {
				return Err(Self::supervised_refusal(x, "the operator holds no resting order in the Arca that sells it or is paid in it"));
			}
		}
		let terms = OrderTerms { asset_a: a, asset_b: b, rate_num: ask.rate_num, rate_den: ask.rate_den, min_lot: ask.min_lot };
		terms.check().map_err(|e| Error::Refused(e.to_string()))?;
		if ask.amount < ask.min_lot {
			return Err(Error::Refused(format!("an order of {} is below its own min_lot of {}: no fill of it could be made", ask.amount,
				ask.min_lot)));
		}
		let full_price = terms.price(ask.amount).ok_or_else(|| Error::Refused(format!("the price of {} at {}/{} does not fit in 64 bits",
			ask.amount, ask.rate_num, ask.rate_den)))?;
		if ask.expiry < TIME_LOCKS_FROM {
			return Err(Error::Refused(format!("an expiry of {} is a height: a resting order's landed order is refundable from a median \
				time (500,000,000 and above)", ask.expiry)));
		}
		let now = self.now()?.to_consensus_u32();
		let margin_s = info["fills"]["order_margin_seconds"].as_u64().unwrap_or(21_600) as u32;
		let earliest = now.saturating_add(margin_s).saturating_add(REST_MARGIN_SECONDS);
		if ask.expiry < earliest {
			return Err(Error::Refused(format!("the order would be refundable from median time {}, and the operator co-signs no fill of an \
				order refundable within {} s: name an expiry of at least {} (the chain's median time is {})", ask.expiry, margin_s, earliest,
				now)));
		}
		Self::min_leaf(info, b)?;
		let min = Self::min_leaf(info, a)?;
		let schedule = schedule_of(info, a);
		// Whether the wallet's live coins can rest the order at all: walked
		// furthest from their exit date first, as a payment walks them, until
		// they hold the amount and the refresh fees, with no change or change
		// of at least the operator's smallest leaf. A coin given up in a
		// refresh that waits is taken back first when the live coins fall
		// short.
		self.free_when_short(a, ask.amount)?;
		let coins = self.coins_to_give(a, super::places::Spend::Trade)?;
		// The schedule charges nothing when it has neither a rate nor a base:
		// then no coin needs reading for its date.
		let free = schedule["refresh_ppm"].as_u64().unwrap_or(0) == 0
			&& schedule["refresh_base"].as_str().and_then(|b| b.parse::<u64>().ok()).unwrap_or(0) == 0;
		let mut priced: Vec<(u64, u64)> = Vec::with_capacity(coins.len());
		let (mut total, mut fee, mut walked) = (0u64, 0u64, None);
		for (i, c) in coins.iter().enumerate() {
			let f = if free { 0 } else {
				let (record, held) = self.held(&c.row)?;
				let expiry = self.service_expiry(&record, &held)?;
				refresh_fee(&schedule, c.coin.value, expiry, now)
			};
			priced.push((c.coin.value, f));
			if walked.is_some() {
				continue;
			}
			if i == super::round::MAX_GIVEN {
				return Err(Self::too_many_coins(a, total, ask.amount.saturating_add(fee)));
			}
			fee = fee.saturating_add(f);
			total = total.saturating_add(c.coin.value);
			if total.checked_sub(ask.amount.saturating_add(fee)).is_some_and(|c| c == 0 || c >= min) {
				walked = Some(i + 1);
			}
		}
		let Some(walked) = walked else {
			// Coins a round must refresh or make final first: said so, naming
			// them, as an order placed in a round says it.
			let held = self.round_first(info, a, super::places::Spend::Pay, None, super::pay::Reads::ALL)?;
			if let Some(e) = self.settle_first_of(a, total, ask.amount.saturating_add(fee), held) {
				return Err(e);
			}
			return Err(self.short_of(a, ask.amount.saturating_add(fee).saturating_sub(total).max(1), format!("the wallet's live coins of \
				asset {} hold {} and the order of {} and its refresh fees need {}, with any change at least the operator's smallest leaf of \
				{}: board or receive more, or rest less", a, total, ask.amount, ask.amount.saturating_add(fee), min))?);
		};
		// Of the sets that can rest it, the one that leaves the least change:
		// every coin given up in a round is fronted anew by the operator, and
		// the change is a coin it fronts for nothing the order needs (and
		// pays a refresh fee on). A maker that cancels an order and rests it
		// again so gives up the cancelled order's own coin, not its largest.
		let pick = least_change(&priced, ask.amount, min, super::round::MAX_GIVEN, walked)
			.expect("the walk found a set, so the least-change search finds one");
		let fee: u64 = pick.iter().map(|&i| priced[i].1).sum();
		let change = pick.iter().map(|&i| priced[i].0).sum::<u64>() - ask.amount - fee;
		let mut coins: Vec<Option<In>> = coins.into_iter().map(Some).collect();
		let chosen: Vec<In> = pick.iter().map(|&i| coins[i].take().expect("each coin picked once")).collect();
		let bound = max_fee_ppm.unwrap_or(DEFAULT_MAX_FEE_PPM);
		if !fee_within(fee, ask.amount, bound) {
			return Err(Error::Refused(format!("resting the order costs {} of asset {}, above the wallet's bound of {} ppm of its amount {} \
				(raise it with max_fee_ppm)", fee, a, bound, ask.amount)));
		}
		let q = json!({
			"sell": a.to_string(), "amount": ask.amount.to_string(), "want": b.to_string(), "rate_num": ask.rate_num.to_string(),
			"rate_den": ask.rate_den.to_string(), "min_lot": ask.min_lot.to_string(), "expiry": ask.expiry,
			"full_price": full_price.to_string(),
			"fee": {"asset": a.to_string(), "amount": fee.to_string()},
			"gives": chosen.iter().map(|c| c.row.leaf_id.clone()).collect::<Vec<_>>(),
			"change": change.to_string(),
		});
		Ok((q, RestPlan { coins: chosen, fee, change }))
	}

	/// Rests `ask` in the tree (see the [module documentation](self)). With
	/// `shown`, it goes ahead only on the fee and the coins the program
	/// showed (a [`Self::order_rest_quote`]'s `fee` and `gives`). Answers the
	/// order, named by the participation that rests it until its round makes
	/// its coin; `sync` completes the participation and publishes the order.
	pub fn order_rest(&mut self, ask: &RestAsk, max_fee_ppm: Option<u64>, shown: Option<&Value>) -> Result<Value, Error> {
		self.witnessed_now()?;
		let info = self.server_info()?;
		let (quote, plan) = self.rest_plan(&info, ask, max_fee_ppm)?;
		if let Some(s) = shown {
			for k in ["fee", "gives"] {
				if s[k] != quote[k] {
					return Err(Error::Refused(format!("the order's {} changed since it was shown: it is now {}", k, quote[k])));
				}
			}
		}
		// The order's leaf key, its four credit keys, and the order key its
		// landed order pays and refunds to.
		let nonce = self.keys.owner_nonce()?;
		let owner = self.keys.leaf_xonly(&nonce)?;
		let mut credit_nonces = [[0u8; 32]; CREDIT_KEYS];
		let mut credits = [[0u8; 32]; CREDIT_KEYS];
		for i in 0..CREDIT_KEYS {
			credit_nonces[i] = self.keys.owner_nonce()?;
			credits[i] = self.keys.leaf_xonly(&credit_nonces[i])?.serialize();
		}
		let index = self.store.take_index(ORDERS)?;
		let pays = self.keys.order_script(index)?;
		let landed = SeqdexOrder {
			terms: OrderTerms { asset_a: ask.sell, asset_b: ask.want, rate_num: ask.rate_num, rate_den: ask.rate_den, min_lot: ask.min_lot },
			maker: sha256(pays.as_bytes()),
			expiry: ask.expiry,
			refund_key: self.keys.order(index)?.x_only_public_key().0,
			version: arca_covenant::order::SeqdexVersion::V2,
		};
		let terms = OrderLeafTerms { landed, credits };
		terms.check(ask.sell, &owner, &self.operator).map_err(|e| Error::Refused(e.to_string()))?;
		self.store.put_nonce(&nonce, &owner.serialize(), "resting order")?;
		for (i, n) in credit_nonces.iter().enumerate() {
			self.store.put_nonce(n, &credits[i], "order credit")?;
		}
		let terms_json = order_terms_json(&terms);
		let mut wanted = vec![Wanted::Leaf { asset: ask.sell, value: ask.amount, template: Template::Order3, owner, owner_nonce: nonce,
			exit_delay: self.exit_delay(), order: Some(terms), landing: None, channel: None }];
		let mut wanted_json = vec![json!({"nonce": hex(&nonce), "asset": ask.sell.to_string(), "value": ask.amount.to_string(),
			"order": terms_json})];
		if plan.change > 0 {
			let (w, entry) = self.change_wanted(&info, ask.sell, plan.change, "order change")?;
			wanted.push(w);
			wanted_json.push(entry);
		}
		let fees = vec![(ask.sell, plan.fee)];
		let ids: Vec<LeafId> = plan.coins.iter().map(|c| c.coin.id).collect();
		let id = participation_id(&self.genesis, &self.operator, &ids, &wanted, &fees, None);
		let mut inputs = vec![];
		for c in &plan.coins {
			let k = self.coin_key(&c.row.owner_nonce)?;
			inputs.push(json!({"leaf_id": c.row.leaf_id, "attestation": hex(sign(&k, &id).as_ref())}));
		}
		let mut outputs = vec![];
		for w in &wanted {
			let mut j = w.json();
			if let Wanted::Leaf { owner_nonce, .. } = w {
				let k = self.keys.leaf(owner_nonce)?;
				j["leaf"]["key_proof"] = json!(hex(sign(&k, &key_proof_digest(&id)).as_ref()));
				let (mailbox, proof) = self.binding(&k)?;
				j["leaf"]["mailbox"] = json!(mailbox);
				j["leaf"]["mailbox_proof"] = json!(proof);
			}
			outputs.push(j);
		}
		let body = json!({"inputs": inputs, "outputs": outputs,
			"fees": fees.iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>()});
		let pid = hex(&id);
		let given: Vec<String> = plan.coins.iter().map(|c| c.row.leaf_id.clone()).collect();
		let row = RestingRow {
			id: pid.clone(), nonce, terms: wanted_json[0]["order"].to_string(), amount: ask.amount,
			credit_nonces: credit_nonces.iter().map(|n| hex(n)).collect(), order_leaf: None, state: "participating".into(),
		};
		self.store.atomically(|s| {
			s.put_participation(&pid, &body.to_string(), &serde_json::to_string(&given).expect("strings"),
				&Value::Array(wanted_json.clone()).to_string())?;
			for l in &given {
				s.set_coin_state(l, "given", &format!("resting order {}", pid))?;
			}
			s.put_resting(&row)
		})?;
		let answer = self.submit_participation_body(&pid, &body, &given)?;
		Ok(json!({"order": pid, "state": answer["state"], "terms": wanted_json[0]["order"], "amount": ask.amount.to_string(),
			"landed_pays": hex(pays.as_bytes()),
			"fee": quote["fee"], "gives": given, "change": plan.change.to_string(),
			"note": self.spelling.say("resting: once the operator's round makes the order's leaf and is final, {sync} hands over the \
				forfeits and publishes the order; takers then fill it in the tree while the wallet is away, and each {sync} after takes \
				up its credits and what rests")}))
	}

	/// Moves each resting order on as far as `sync` takes it: once its
	/// participation is released and the wallet holds its coin, publishes it;
	/// a participation that ended without its round is the end of the order.
	/// Then, once every order is done, sends again each fill the wallet sent
	/// and has no answer to, and delegates each fill's order coin: in a pass
	/// of `sync` in slices, in the slice that ends the step, so once a pass.
	pub(crate) fn progress_resting(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for r in self.store.restings()? {
			match self.slice_item(&r.id) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			if r.state == "refreshing" {
				if let Some(v) = self.progress_refresh(&r)? {
					out.push(v);
				}
				continue;
			}
			if r.state != "participating" {
				continue;
			}
			let Some(p) = self.store.participation(&r.id)? else { continue };
			let state = p.4.as_str();
			match state {
				"released" => {},
				"submitting" | "pending" | "issued" | "forfeiting" => continue,
				other => {
					self.store.set_resting(&r.id, None, "not_rested")?;
					out.push(json!({"order": r.id, "state": "not_rested", "note": format!("its participation is {}: the order was not rested, \
						and its coins are the wallet's", other)}));
					continue;
				},
			}
			let Some(leaf) = self.store.nonce(&r.nonce)?.and_then(|n| n.leaf_id) else { continue };
			match self.publish_resting(&r, &leaf) {
				Ok(v) => {
					self.store.set_resting(&r.id, Some(&leaf), "published")?;
					out.push(json!({"order": leaf, "state": v["state"], "published": true, "value": v["value"]}));
				},
				Err(e) => out.push(json!({"order": leaf, "state": "unpublished", "error": e.to_string()})),
			}
		}
		// A slice that stopped among the orders leaves the fills to the slice
		// that ends the step: run in each, a fill still unanswered would be
		// sent again, and named again in the step's answer, every slice.
		if self.slice_cut() {
			return Ok(out);
		}
		out.extend(self.retry_fills()?);
		out.extend(self.delegate_fills()?);
		Ok(out)
	}

	/// For each order coin of the wallet's that a fill spent, once the
	/// wallet holds a coin that fill made (its credit, or the order resting
	/// again): the order coin's delegation of its release into the fill, so
	/// that the lowest nodes it rests on come back once the fill's coins are
	/// refreshed. The taker's leaves come from the operator
	/// (`order_fill_delegation_terms`) and are checked against the fill's
	/// outputs in the coin's own record (`Delegation::for_filled_order`), so
	/// the delegation names exactly the outputs the operator signed. Each
	/// order coin is done once, and only the order's first coin delegates:
	/// an order resting again carries the same key, and a second delegation
	/// by it would stand in for the first ([`arca_covenant::ValidCoin::is_rest`]),
	/// so a node under a partly filled order comes back at its batch's expiry.
	fn delegate_fills(&mut self) -> Result<Vec<Value>, Error> {
		use arca_covenant::transfer::FillLeaf;
		let mut done: BTreeSet<String> = self.store.meta(FILLS_DELEGATED)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let mut out = vec![];
		// A fill coin's row names its kind (the kind of its record): only
		// those are read. Skip fills whose order coin is already in `done`
		// from the record's own terms before calling `held(&row)`, and
		// batch-prefetch finality for any remaining candidate fill coins.
		let mut pending = vec![];
		for row in self.store.coins_of_kind("fill")? {
			let Ok(CoinRecord::Fill(f)) = CoinRecord::from_bytes(&row.record) else { continue };
			if !matches!(f.leaf, FillLeaf::Credit { .. } | FillLeaf::Rest { .. }) {
				continue;
			}
			if let Ok(terms) = f.fill.order.terms() {
				if done.contains(&terms.id.to_string()) {
					continue;
				}
			}
			pending.push((row, f));
		}
		if !pending.is_empty() {
			let mut bases: Vec<elements::Txid> = pending.iter()
				.flat_map(|(r, _)| r.bases.iter())
				.filter_map(|t| elements::Txid::from_str(t).ok())
				.collect();
			bases.sort();
			bases.dedup();
			self.chain.read_ahead_finality(&bases);
		}
		for (row, f) in pending {
			if let Ok(terms) = f.fill.order.terms() {
				if done.contains(&terms.id.to_string()) {
					continue;
				}
			}
			let Ok((_, a)) = self.held(&row) else { continue };
			let made = a.valid;
			let arca_covenant::ValidOrigin::Fill { order, .. } = &made.origin else { continue };
			let order_coin = order.id.to_string();
			if done.contains(&order_coin) {
				continue;
			}
			if order.release_nodes().is_empty() || order.is_rest() {
				done.insert(order_coin);
				continue;
			}
			match self.delegate_fill(&f.fill.order, &made, &order_coin) {
				Ok(v) => {
					done.insert(order_coin);
					out.push(v);
				},
				Err(e) => out.push(json!({"order_coin": order_coin, "delegated": false, "error": e.to_string()})),
			}
		}
		self.store.set_meta(FILLS_DELEGATED, &serde_json::to_string(&done).map_err(|e| Error::Store(e.to_string()))?)?;
		Ok(out)
	}

	/// The delegation of the order coin `order_coin` (whose record is
	/// `order_record`) into the fill that made `made`.
	fn delegate_fill(&self, order_record: &CoinRecord, made: &arca_covenant::ValidCoin, order_coin: &str) -> Result<Value, Error> {
		use arca_covenant::transfer::FillLeaf;
		self.witnessed_now()?;
		let t = self.server.post("order_fill_delegation_terms", &json!({"order_coin": order_coin}))?;
		if t["delegated"] == true {
			return Ok(json!({"order_coin": order_coin, "delegated": true}));
		}
		let mut takers = vec![];
		for l in t["takers"].as_array().into_iter().flatten() {
			takers.push(NewLeaf { lock_landing: None, lock: None,
				v2: false, htlc: None, landing: None,
				owner: parse_key(&l["owner"], "a taker's leaf")?,
				owner_nonce: unhex32(l["owner_nonce"].as_str().unwrap_or(""))?,
				creator_nonce: unhex32(l["creator_nonce"].as_str().unwrap_or(""))?,
				exit_delay: RelativeTime::from_units(l["exit_delay_units"].as_u64().unwrap_or(0) as u16).map_err(|e| Error::Parse(e.to_string()))?,
			});
		}
		let d = arca_covenant::Delegation::for_filled_order(made, &takers)
			.map_err(|e| Error::Refused(format!("the operator's terms for the fill of order coin {}: {}", order_coin, e)))?;
		// The order coin's key: the order's own, under its first coin's nonce.
		let nonce = match order_record {
			CoinRecord::Leaf { record, .. } => record.owner_nonce,
			CoinRecord::Fill(g) => match g.leaf {
				FillLeaf::Rest { owner_nonce } => owner_nonce,
				_ => return Err(Error::Refused(format!("order coin {} is no order's", order_coin))),
			},
			_ => return Err(Error::Refused(format!("order coin {} is no order's", order_coin))),
		};
		let key = self.coin_key(&nonce)?;
		if key.x_only_public_key().0 != d.from {
			return Err(Error::Keys(format!("the wallet's key for order coin {} is not the coin's", order_coin)));
		}
		let a = self.hand_over("order_fill_delegation", &json!({"order_coin": order_coin,
			"signature": hex(sign(&key, &d.message().digest).as_ref())}))?;
		Ok(json!({"order_coin": order_coin, "delegated": true, "kept": a["kept"]}))
	}

	/// Publishes the resting order whose round made the coin `leaf`.
	fn publish_resting(&self, r: &RestingRow, leaf: &str) -> Result<Value, Error> {
		let row = self.store.coin(leaf)?.ok_or_else(|| Error::Store(format!("coin {} is gone", leaf)))?;
		let id = LeafId::from_str(leaf).map_err(|e| Error::Store(e.to_string()))?;
		// The current coin's credit nonces: the last four.
		let mut nonces = [[0u8; 32]; CREDIT_KEYS];
		let from = r.credit_nonces.len().saturating_sub(CREDIT_KEYS);
		for (i, n) in r.credit_nonces.iter().skip(from).enumerate().take(CREDIT_KEYS) {
			nonces[i] = unhex32(n)?;
		}
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let key = self.keys.leaf(&r.nonce)?;
		let digest = publish_digest(&self.genesis, &self.operator, &id, &nonces, &mailbox);
		let mut body = json!({
			"record": hex(&row.record), "credit_nonces": r.credit_nonces[from..], "mailbox": hex(&mailbox.serialize()),
			"signature": hex(sign(&key, &digest).as_ref()),
		});
		// The record formats this wallet reads: a taker gives a coin of the
		// newer format, and asks for the checkpoint exit, only to a maker
		// that names it. An operator that publishes no `checkpoint_exit`
		// predates the field and would refuse it.
		if self.server_info()?.get("checkpoint_exit").is_some() {
			body["record_formats"] = json!(arca_covenant::RECORD_FORMATS);
		}
		self.hand_over("order_publish", &body)
	}

	/// How the wallet's resting orders stand, as the operator shows them, and
	/// with `ids` other orders by their ids; each of the wallet's own with
	/// the credits and the remainders the wallet holds of it. With `brief`,
	/// the wallet's own as its store holds them (`order`, `rested_by`, `state`,
	/// `amount`), and the operator asked of `ids` alone: a maker that rests
	/// orders all day has thousands of its own, long filled or cancelled, and
	/// follows the few it keeps resting by their ids.
	pub fn resting_orders(&self, ids: &[String], brief: bool) -> Result<Value, Error> {
		let mine = self.store.restings()?;
		let mut ask: Vec<String> = if brief { vec![] } else { mine.iter().filter_map(|r| r.order_leaf.clone()).collect() };
		ask.extend(ids.iter().cloned());
		// Every order the wallet ever rested is asked after, so a busy maker
		// soon names more than one read may: they are read a chunk at a time.
		let mut states = vec![];
		for read in order_state_reads(&ask) {
			states.extend(self.server.post("order_state", &json!({"orders": read}))?["orders"].as_array().cloned().unwrap_or_default());
		}
		let served = Value::Array(states);
		let mut out = vec![];
		for r in &mine {
			let mut v = json!({"order": r.order_leaf, "rested_by": r.id, "state": r.state, "amount": r.amount.to_string()});
			if brief {
				out.push(v);
				continue;
			}
			if let Some(leaf) = &r.order_leaf {
				if let Some(s) = served.as_array().into_iter().flatten().find(|s| s["order"].as_str() == Some(leaf)) {
					let mut op = json!({"state": s["state"], "coin": s["coin"], "value": s["value"], "fills_left": s["fills_left"],
						"fills": s["fills"], "hops": s["hops"], "whole_only": s["whole_only"], "terms": s["terms"]});
					if let Some(exit) = s["exit_coin"].as_str() {
						op["exit_coin"] = json!(exit);
					}
					v["operator"] = op;
				}
			}
			let mut credits = vec![];
			for n in &r.credit_nonces {
				let Some(leaf) = self.store.nonce(&unhex32(n)?)?.and_then(|x| x.leaf_id) else { continue };
				if let Some(c) = self.store.coin(&leaf)? {
					credits.push(json!({"leaf_id": c.leaf_id, "asset": c.asset, "value": c.value.to_string(), "state": c.state}));
				}
			}
			v["credits"] = json!(credits);
			out.push(v);
		}
		let others: Vec<Value> = served.as_array().into_iter().flatten()
			.filter(|s| ids.iter().any(|i| s["order"].as_str() == Some(i.as_str()))).cloned().collect();
		Ok(json!({"orders": out, "others": others}))
	}

	/// What filling `amount` (all of it when `None`) of another maker's
	/// resting order `order` would cost, before anything is signed: the
	/// order as the operator serves it now (`served`, the coin it rests at
	/// among it), what the fill takes and pays, its fee in the asset paid,
	/// the coins given up and the change. Refuses what
	/// [`Self::order_fill_resting`] refuses for the same reason.
	pub fn order_fill_resting_quote(&mut self, order: &str, amount: Option<u64>) -> Result<Value, Error> {
		let _quote = self.quoting();
		self.witnessed_now()?;
		let info = self.server_info()?;
		let o = self.served_order(order)?;
		// Refused here as the fill would refuse it, so a program leaves the
		// order out of what it offers rather than show a fill that cannot go.
		self.resting_exit(&info, &o)?;
		let leaf = |w: &Wallet| -> Result<NewLeaf, Error> {
			let n = w.keys.owner_nonce()?;
			Ok(NewLeaf { lock_landing: None, lock: None, v2: false, owner: w.keys.leaf_xonly(&n)?, owner_nonce: n, creator_nonce: random32(), exit_delay: w.exit_delay(), htlc: None, landing: None })
		};
		let (got, change_leaf) = (leaf(self)?, leaf(self)?);
		let f = self.resting_fill_plan(&info, order, &o, amount, &got, &change_leaf)?;
		self.quoted(Ok(f.quote(order, &o)))
	}

	/// Whether a fill of the order served as `o` moves the taker's coins
	/// into checkpoints with their owners' exit: when the operator co-signs
	/// them and the order's maker reads the record format they make. Refused
	/// when it cannot and the wallet requires the exit
	/// ([`Wallet::require_checkpoint_exit`]).
	fn resting_exit(&self, info: &Value, o: &Value) -> Result<bool, Error> {
		let maker_reads = Self::reads_exit_format(&json!({"reads": o["maker_reads"]}));
		let checkpoint_exit = Self::checkpoint_exit_offered(info) && maker_reads;
		if !checkpoint_exit {
			self.exit_required(if maker_reads { "the operator does not offer it (info.checkpoint_exit)" } else {
				"the order's maker reads no coin record of the format it makes (an older build)" })?;
		}
		Ok(checkpoint_exit)
	}

	/// The order `order` as the operator serves it now, resting.
	fn served_order(&self, order: &str) -> Result<Value, Error> {
		let st = self.server.post("order_state", &json!({"orders": [order]}))?;
		let o = st["orders"].as_array().and_then(|a| a.first()).cloned()
			.ok_or_else(|| Error::Refused(format!("the operator has no resting order {} published", order)))?;
		if o["state"].as_str() != Some("resting") {
			return Err(Error::Refused(format!("order {} is {}: it takes no fill", order, o["state"])));
		}
		Ok(o)
	}

	/// The fill of `amount` of `order`, served as `o`, into the leaves `got`
	/// (what it takes) and `change_leaf` (the change): the order's coin
	/// checked against its round, the plan, and the wallet's coins.
	fn resting_fill_plan(&mut self, info: &Value, order: &str, o: &Value, amount: Option<u64>, got: &NewLeaf, change_leaf: &NewLeaf)
		-> Result<RestingFill, Error>
	{
		// The order's coin, from its record, checked against its round as a
		// coin received is: the fill rests on it.
		let asset_a = AssetId::from_str(o["asset"].as_str().unwrap_or("")).map_err(|e| Error::Parse(e.to_string()))?;
		let terms = order_terms_from_json(&o["terms"], asset_a).map_err(|e| Error::Parse(e.to_string()))?;
		let delay = RelativeTime::from_units(o["exit_delay_units"].as_u64().unwrap_or(0) as u16).map_err(|e| Error::Parse(e.to_string()))?;
		let policy = terms.policy(parse_key(&o["owner"], "the order's owner")?, self.operator, unhex32(o["salt"].as_str().unwrap_or(""))?,
			self.genesis, delay);
		let record = CoinRecord::from_bytes(&unhex(o["record"].as_str().unwrap_or(""))?)
			.map_err(|e| Error::Refused(format!("the order's record does not decode: {}", e)))?;
		let now = self.now()?;
		let held = self.assess(&record, &self.receipt_policy(now), None)?;
		// When the order's coin expires as the operator serves it: its first
		// expiry, or a board's service expiry where it rests on one.
		let order_expiry = self.service_expiry(&record, &held)?;
		let oc = held.valid;
		if oc.id.to_string() != o["coin"].as_str().unwrap_or("") || oc.leaf.order_policy() != Some(policy) {
			return Err(Error::Refused(format!("the operator serves order {} at coin {}, whose record is coin {} of other terms", order,
				o["coin"], oc.id)));
		}
		let filled = amount.unwrap_or(oc.value);
		let plan = policy.plan(oc.value, filled).map_err(|e| Error::Refused(e.to_string()))?;
		// A fill that leaves part of the order resting must leave it short of
		// the operator's depth limit, where its maker can still cancel it:
		// once the order's coin is that deep, only the whole remainder is
		// offered.
		let limit = super::pay::depth_limit(info);
		let partial = plan.rest.is_some();
		if limit.is_some_and(|l| oc.hops + 1 > l) {
			return Err(Error::Refused(format!("order {} rests at a coin {} reassignments from a round, at the operator's depth limit of {}: \
				the operator co-signs no fill of it until its maker refreshes it", order, oc.hops, limit.unwrap_or(0))));
		}
		// The operator says so of the order too (`whole_only` in its state
		// view), whatever the library counts: its word is the one it co-signs by.
		if partial && (o["whole_only"].as_bool() == Some(true) || !part_fill_allowed(oc.hops, 0, limit)) {
			return Err(Error::Refused(format!("order {} rests at a coin {} reassignments from a round: a fill of part of it would leave the \
				rest at the operator's depth limit of {}, where its maker could no longer cancel it, so the operator takes only a fill of the \
				whole remainder, {} (fill it without an amount), until its maker refreshes it", order, oc.hops, limit.unwrap_or(0), oc.value)));
		}
		let asset_b = policy.terms().asset_b;
		let price = plan.credit.value;
		let m = self.margins(info, asset_b)?;
		let min = Self::min_leaf(info, asset_b)?;
		Self::min_leaf(info, asset_a)?;
		// The coins: of the asset the order is paid in, expiring no earlier
		// than the order's coin as the operator counts it (a coin resting on a
		// board by the board's service expiry, when that comes first), until
		// they hold the price, every margin and change of none or at least the
		// smallest leaf.
		// A coin given up in a refresh that waits is taken back first when
		// the live coins fall short.
		let exit_only = self.requires_checkpoint_exit();
		if !exit_only {
			self.free_when_short(asset_b, price)?;
		} else {
			let have: u64 = self.spendable_coins(asset_b)?.into_iter()
				.filter(|i| i.coin.exit_allowed())
				.map(|i| i.coin.value)
				.sum();
			let refresh_have = self.exit_capable_pending_refresh_value(asset_b)?;
			if have <= price && refresh_have > 0 && have.saturating_add(refresh_have) > price {
				self.free_refreshes(asset_b)?;
			}
		}
		let pool = self.coins_to_give(asset_b, super::places::Spend::Trade)?;
		let select = |maker_reads: bool, exit_only: bool| -> Result<_, Error> {
			select_fill(&pool, maker_reads, exit_only, asset_b, price, min, order_expiry, oc.hops, partial, limit,
				|coin| self.checkpoint_margin_of(coin, &m),
				|chosen| {
					let outs = fill_outputs(&plan, &policy, (got, filled), Some((change_leaf, asset_b, 1)), self);
					fill_margin(&oc, &plan, chosen, &outs, &m)
				})
		};
		let maker_reads = Self::reads_exit_format(&json!({"reads": o["maker_reads"]}));
		let (chosen, kept, done, unread, too_deep, no_exit) = select(maker_reads, exit_only)?;
		let Some((fee, change)) = done else {
			if too_deep > 0 && partial && kept.saturating_add(too_deep) > price {
				return Err(Error::Refused(format!("the wallet's coins of asset {} that would pay this part fill are so many reassignments \
					from a round that the rest of order {} would land at the operator's depth limit of {}, where its maker could no longer \
					cancel it: fill the whole remainder, {}, or refresh those coins in a round first", asset_b, order, limit.unwrap_or(0),
					oc.value)));
			}
			// Coins enough, but of a format the order's maker cannot read:
			// say so, as a payment or a swap with an older build does.
			if unread > 0 {
				let covers = select(true, exit_only)?.2.is_some();
				if let Some(reason) = older_maker_refusal(asset_b, filled, covers) {
					return Err(reason);
				}
			}
			// Coins a round must refresh or make final first (the fill pays out
			// of round, so the operator's depth limit counts too): said so,
			// naming them, as a payment says it.
			let held = self.round_first(info, asset_b, super::places::Spend::Pay, super::pay::depth_limit(info), super::pay::Reads::ALL)?;
			if let Some(e) = self.settle_first_of(asset_b, kept, price.saturating_add(1), held) {
				return Err(e);
			}
			if no_exit > 0 {
				let unconstrained = select(maker_reads, false)?;
				if unconstrained.2.is_some() {
					if let Some(c) = unconstrained.0.iter().find(|c| !c.coin.exit_allowed()) {
						self.exit_required(&format!("coin {} it would give cannot have it (its kind of leaf takes no checkpoint exit)", c.coin.id))?;
					}
				}
			}
			return Err(self.short_of(asset_b, price.saturating_sub(kept).max(1), format!("the wallet's live coins of asset {} that expire \
				no earlier than the order's coin (median time {}) keep {} past their checkpoints; the fill of {} costs {} and its fee, with \
				change of none or at least {}", asset_b, order_expiry, kept, filled, price, min))?);
		};
		let in_total: u64 = chosen.iter().map(|c| c.coin.value).sum();
		let total_margins: u64 = chosen.iter().map(|c| c.coin.value.saturating_sub(c.checkpoint_value)).sum::<u64>().saturating_add(fee);
		if !fee_within(total_margins, in_total, DEFAULT_MAX_FEE_PPM) {
			let own_ceiling = match self.chain.floor_per_kvb(asset_b)? {
				None => (chosen.len() as u64).saturating_add(1).saturating_mul(super::pay::MARGIN_HEADROOM),
				Some(floor) => {
					let own_m = Margins { floor: Some(floor), multiple: super::pay::MARGIN_MULTIPLE, max_multiple: super::pay::MARGIN_HEADROOM };
					let mut need = 0u64;
					for c in &chosen {
						need = need.saturating_add(self.checkpoint_margin_of(&c.coin, &own_m)?);
					}
					let outs = fill_outputs(&plan, &policy, (got, filled), (change > 0).then_some((change_leaf, asset_b, change)), self);
					need = need.saturating_add(fill_margin(&oc, &plan, &chosen, &outs, &own_m)?);
					need.saturating_add(need.div_ceil(3))
				},
			};
			if total_margins > own_ceiling {
				return Err(Error::Refused(format!("the operator's floor in asset {} asks margins of {} on coins of {}, above the wallet's \
					bound ({} ppm / {} own): nothing is signed", asset_b, total_margins, in_total, DEFAULT_MAX_FEE_PPM, own_ceiling)));
			}
		}
		Ok(RestingFill { oc, policy, plan, filled, price, fee, change, chosen, asset_a, asset_b })
	}

	/// Fills `amount` (all of it when `None`) of another maker's resting
	/// order `order` in the tree (see the [module documentation](self)).
	/// With `shown` (an [`Self::order_fill_resting_quote`]'s answer), the fill
	/// is made of the order as the quote served it, at the coin it rested at
	/// then, and goes ahead only on the fee and the coins it showed: if the
	/// order has moved since (another taker filled it), the operator refuses
	/// it with `order_moved`, and a new quote names the coin it rests at now.
	pub fn order_fill_resting(&mut self, order: &str, amount: Option<u64>, shown: Option<&Value>) -> Result<Value, Error> {
		self.witnessed_now()?;
		let info = self.server_info()?;
		let o = match shown {
			Some(s) => {
				if s["order"].as_str() != Some(order) || !s["served"].is_object() {
					return Err(Error::Refused(format!("the quote shown is not a quote of a fill of order {}", order)));
				}
				s["served"].clone()
			},
			None => self.served_order(order)?,
		};
		// The taker's coins into checkpoints with their owners' exit where
		// the operator co-signs them: a fill the maker and the operator never
		// complete then gives them back (`arca_covenant::checkpoint`). The
		// maker's order coin is spent only if the fill confirms.
		let checkpoint_exit = self.resting_exit(&info, &o)?;
		// Size with a probe leaf first so no nonces are stored if planning or
		// `shown` refuses the fill.
		let probe = NewLeaf { lock_landing: None, lock: None, v2: false, owner: self.operator, owner_nonce: [0; 32], creator_nonce: [0; 32],
			exit_delay: self.exit_delay(), htlc: None, landing: None };
		let f = self.resting_fill_plan(&info, order, &o, amount, &probe, &probe)?;
		if let Some(s) = shown {
			let q = f.quote(order, &o);
			for k in ["filled", "paid", "fee", "gives"] {
				if s[k] != q[k] {
					return Err(Error::Refused(format!("the fill's {} changed since it was shown: it is now {}", k, q[k])));
				}
			}
		}
		let RestingFill { oc, policy, plan, filled, price, fee, change, chosen, asset_a, asset_b } = f;
		if let Some(c) = chosen.iter().find(|c| !c.coin.exit_allowed()) {
			self.exit_required(&format!("coin {} it would give cannot have it (its kind of leaf takes no checkpoint exit)", c.coin.id))?;
		}
		// The fill request names no template: the operator makes the
		// taker's leaves vtxo-1.
		let got = self.own_vtxo1_leaf_for("resting order fill")?;
		let change_leaf = (change > 0).then(|| self.own_vtxo1_leaf_for("change")).transpose()?;
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let outputs = fill_outputs(&plan, &policy, (&got, filled), change_leaf.as_ref().map(|l| (l, asset_b, change)), self);
		let tplan = TransferPlan { locks: vec![], checkpoint_exit, inputs: chosen.iter().map(|c| (c.coin.clone(), c.checkpoint_value)).collect(), outputs: outputs.clone() };
		if let Some(k) = (0..tplan.inputs.len()).find(|k| !tplan.exit(*k)) {
			self.exit_required(&format!("coin {} it would give cannot have it (its kind of leaf takes no checkpoint exit)", tplan.inputs[k].0.id))?;
		}
		// The fill spends the order's coin at input 0 and the checkpoints
		// after it: a vtxo-2 checkpoint's pair names them all, its own index
		// one past its place among the checkpoints (`fill_tx`).
		let mut named = vec![oc.output().txout()];
		named.extend((0..chosen.len()).map(|j| tplan.checkpoint_output(j).txout()));
		// Each coin resting on a lowest node with RECLAIM-D delegates its
		// release into every output of the fill: the credit, the order resting
		// again, the taker's leaves.
		let mut takers = vec![got.clone()];
		if let Some(ch) = &change_leaf {
			takers.push(*ch);
		}
		let mut inputs = vec![];
		for (k, c) in chosen.iter().enumerate() {
			let key = self.coin_key(&c.row.owner_nonce)?;
			let cp = sign(&key, &tplan.checkpoint_message(k).map_err(|e| Error::Refused(e.to_string()))?.digest);
			let re = sign(&key, &tplan.checkpoint(k).message_in(k as u32 + 1, &named, &outputs)
				.map_err(|e| Error::Refused(e.to_string()))?.digest);
			let mut input = json!({"leaf_id": c.row.leaf_id, "checkpoint_value": c.checkpoint_value.to_string(),
				"checkpoint_sig": hex(cp.as_ref()), "reassignment_sig": hex(re.as_ref())});
			if !c.coin.release_nodes().is_empty() && !c.coin.is_rest() {
				let d = arca_covenant::Delegation::for_fill(&c.coin.leaf, &policy, &outputs, &takers)
					.map_err(|e| Error::Refused(format!("the delegation: {}", e)))?;
				input["delegation_sig"] = json!(hex(sign(&key, &d.message().digest).as_ref()));
			}
			inputs.push(input);
		}
		let leaf_json = |asset: AssetId, value: u64, l: &NewLeaf| json!({
			"asset": asset.to_string(), "value": value.to_string(), "owner": hex(&l.owner.serialize()), "owner_nonce": hex(&l.owner_nonce),
			"creator_nonce": hex(&l.creator_nonce), "exit_delay_units": l.exit_delay.units(), "mailbox": hex(&mailbox.serialize()),
		});
		let mut taker = vec![leaf_json(asset_a, filled, &got)];
		if let Some(ch) = &change_leaf {
			taker.push(leaf_json(asset_b, change, ch));
		}
		let mut body = json!({"order": order, "coin": oc.id.to_string(), "filled": filled.to_string(), "inputs": inputs, "outputs": taker});
		if checkpoint_exit {
			body["checkpoint_exit"] = json!(true);
		}
		let given: Vec<String> = chosen.iter().map(|c| c.row.leaf_id.clone()).collect();
		self.store.atomically(|s| {
			for l in &given {
				s.set_coin_state(l, "sending", &format!("a fill of resting order {}", order))?;
			}
			let mut pending: Vec<Value> = s.meta(PENDING_FILLS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
			pending.push(json!({"body": body, "given": given}));
			s.set_meta(PENDING_FILLS, &Value::Array(pending).to_string())
		})?;
		let answer = self.send_fill(&body, &given)?;
		Ok(json!({"order": order, "filled": filled.to_string(), "paid": price.to_string(), "fee": fee.to_string(),
			"change": change.to_string(), "gives": given, "answer": answer}))
	}

	/// Sends the fill `body`, giving up `given`, and takes up the coins it
	/// makes the wallet's; a refusal gives the coins back, and no answer
	/// leaves the fill to be sent again, byte for byte, by the next `sync`.
	fn send_fill(&mut self, body: &Value, given: &[String]) -> Result<Value, Error> {
		let forget = |w: &Wallet| -> Result<(), Error> {
			let pending: Vec<Value> = w.store.meta(PENDING_FILLS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
			let left: Vec<Value> = pending.into_iter().filter(|p| p["body"] != *body).collect();
			w.store.set_meta(PENDING_FILLS, &Value::Array(left).to_string())
		};
		match self.hand_over("order_fill", body) {
			Ok(done) => {
				// Each coin's record carries the fill, the operator's
				// signatures with it, and is checked as any coin received.
				let outs = done["outputs"].as_array().cloned().unwrap_or_default();
				let mine = body["outputs"].as_array().map_or(0, |a| a.len());
				let mut taken = vec![];
				for o in outs.iter().skip(outs.len().saturating_sub(mine)) {
					let bytes = unhex(o["record"].as_str().unwrap_or(""))?;
					taken.push(self.accept_coin(&bytes, o["leaf_id"].as_str().unwrap_or(""), "resting order fill")?);
				}
				forget(self)?;
				Ok(json!({"transfer_id": done["transfer_id"], "coins": taken}))
			},
			// Refused, and not taken: the coins are the wallet's again, and
			// the refusal is kept once, beside the others.
			Err(e @ Error::Server { .. }) => {
				let swap_held = self.accepted_swap_coins()?;
				self.store.atomically(|s| {
					for l in given {
						if let Some(sid) = swap_held.get(l) {
							s.set_coin_state(l, "offered", &format!("swap {}", sid))?;
						} else {
							s.set_coin_state(l, "live", "")?;
						}
					}
					s.refused(&format!("a fill of resting order {}", body["order"].as_str().unwrap_or("")), &e.to_string())
				})?;
				forget(self)?;
				// A coin of the wallet's own that the operator holds spent, by
				// nothing this store did: another store of the mnemonic (a
				// second device) gave it to a round or paid with it. As for a
				// refused transfer, the wallet reads what the other stores did
				// now rather than at its next catch-up, so it stops counting the
				// coin and holds what replaced it (arca #839).
				// Held out of every spend until a catch-up settles it.
				if let Error::Server { code, message, .. } = &e {
					if let Some(l) = super::pay::leaf_named(message).filter(|l| code == "double_spend" && given.contains(l)) {
						self.caught_up_after_spent(&l)?;
					}
				}
				Err(e)
			},
			Err(e) => Ok(json!({"state": "sent", "error": e.to_string(),
				"note": "the operator did not answer: the fill is sent again, unchanged, by the next sync"})),
		}
	}

	/// Sends again each fill the wallet sent and has no answer to.
	fn retry_fills(&mut self) -> Result<Vec<Value>, Error> {
		let pending: Vec<Value> = self.store.meta(PENDING_FILLS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let mut out = vec![];
		for p in pending {
			let given: Vec<String> = p["given"].as_array().into_iter().flatten().filter_map(|g| g.as_str().map(String::from)).collect();
			// The fill carries the wallet's signatures: its post is a
			// hand-over ([`Wallet::hand_over`]), on a witness asked anew;
			// checked here as well, so a fill while no witness succeeds is
			// said to stand, left to the next sync.
			if let Err(e) = self.witnessed_now() {
				out.push(json!({"fill_of": p["body"]["order"], "answer": {"state": "sent", "error": e.to_string()}}));
				continue;
			}
			match self.send_fill(&p["body"], &given) {
				Ok(v) => out.push(json!({"fill_of": p["body"]["order"], "answer": v})),
				Err(e) => out.push(json!({"fill_of": p["body"]["order"], "refused": e.to_string()})),
			}
		}
		Ok(out)
	}

	/// The wallet's resting order `order` (the id the round's coin gave it)
	/// and the coin it rests at now, live.
	fn resting_to_cancel(&self, order: &str) -> Result<(RestingRow, CoinRow), Error> {
		let r = self.store.restings()?.into_iter().find(|r| r.order_leaf.as_deref() == Some(order) || r.id == order)
			.ok_or_else(|| Error::Refused(format!("the wallet rested no order {}", order)))?;
		let leaf = self.store.nonce(&r.nonce)?.and_then(|n| n.leaf_id);
		let row = match &leaf {
			Some(l) => self.store.coin(l)?,
			None => None,
		};
		// When the round of its refresh left the chain for good, the operator
		// says which coin brings it home (whatever the wallet's own record of
		// the refresh says yet); a read that fails leaves the operator to
		// refuse what it cannot co-sign.
		if let Ok(Some(exit)) = self.lost_exit(&r) {
			return Err(self.lost_refusal(order, &exit));
		}
		let leaf = leaf.ok_or_else(|| Error::Refused(format!("order {} has no coin yet: its round has not made it", order)))?;
		let row = row.ok_or_else(|| Error::Store(format!("coin {} is gone", leaf)))?;
		if r.state == "refreshing" {
			return Err(Error::Refused(format!("order {} is being refreshed in a round (its coin {} is given up for a fresh coin of the same \
				order): once the round is final, sync publishes the new coin and the order rests there", order, leaf)));
		}
		if row.state != "live" || !is_order_coin(&row) {
			return Err(Error::Refused(format!("order {} rests at coin {}, which is {}: nothing rests to cancel", order, leaf, row.state)));
		}
		Ok((r, row))
	}

	/// The coin whose exit brings the wallet's order `r` home whole, when the
	/// operator says the order is `lost`: the round of its refresh left the
	/// chain for good, and the operator co-signs nothing of it any more.
	fn lost_exit(&self, r: &RestingRow) -> Result<Option<String>, Error> {
		let Some(order) = &r.order_leaf else { return Ok(None) };
		let st = self.server.post("order_state", &json!({"orders": [order]}))?;
		let o = st["orders"].as_array().and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
		Ok((o["state"] == "lost").then(|| o["exit_coin"].as_str().map(String::from)).flatten())
	}

	/// The refusal of anything but the exit for a lost order `order`, whose
	/// value is whole in coin `exit`.
	fn lost_refusal(&self, order: &str, exit: &str) -> Error {
		Error::Refused(self.lost_words(order, exit))
	}

	/// What the wallet says of a lost order `order`, whose value is whole in
	/// coin `exit`.
	fn lost_words(&self, order: &str, exit: &str) -> String {
		self.spelling.say(&format!("order {} is lost: the round of its refresh left the chain for good, so the operator \
			co-signs nothing of it any more. Its value is whole in coin {}: take that coin home with {{exit}}, and it lands as SeqDEX's \
			order for the same terms; nothing is lost", order, exit))
	}

	/// What refreshing the wallet's resting order `order` in the operator's
	/// next round would cost, before anything is signed: the coin it rests
	/// at and what it holds (which the order keeps whole), the coins given up
	/// with it for the round's fee, the fee and the change. Refuses what
	/// [`Self::order_refresh_resting`] refuses for the same reason.
	pub fn order_refresh_resting_quote(&mut self, order: &str, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let _quote = self.quoting();
		let info = self.server_info()?;
		let q = self.order_refresh_plan(&info, order, max_fee_ppm).map(|(q, _)| q);
		self.quoted(q)
	}

	fn order_refresh_plan(&mut self, info: &Value, order: &str, max_fee_ppm: Option<u64>) -> Result<(Value, OrderRefresh), Error> {
		if info["fills"]["refresh_keeps_order"].as_bool() != Some(true) {
			return Err(Error::Refused(format!("the operator does not keep a resting order through a refresh (an older operator): cancel \
				order {} instead, and rest it again", order)));
		}
		let (r, row) = self.resting_to_cancel(order)?;
		let (record, held) = self.held(&row)?;
		if !held.all_final() {
			return Err(Error::Refused(format!("order {}'s coin {} is not final: {}", order, row.leaf_id, held.waiting())));
		}
		let oc = held.valid.clone();
		let policy = oc.leaf.order_policy().ok_or_else(|| Error::Refused(format!("coin {} is no order's", row.leaf_id)))?;
		if policy.landed.version != arca_covenant::order::SeqdexVersion::V2 {
			return Err(Error::Refused(format!("order {} rests as order-2, which no round makes any more: cancel it and rest it again", order)));
		}
		let a = policy.terms().asset_a;
		let now = self.now()?.to_consensus_u32();
		if let Some(b) = self.board_expiry(&record, &held.bases)? {
			if now as u64 + arca_covenant::WalletPolicy::EXIT_DEADLINE as u64 >= b as u64 {
				return Err(Error::Refused(format!("order {}'s coin rests on a board whose service ends at median time {}: the operator takes \
					it into a refresh only until its exit deadline, three days before; cancel the order or bring it home", order, b)));
			}
		}
		let schedule = schedule_of(info, a);
		let order_fee = refresh_fee(&schedule, oc.value, self.service_expiry(&record, &held)?, now);
		let min = Self::min_leaf(info, a)?;
		let order_coin = In { lock: None, checkpoint_value: oc.value, row: row.clone(), coin: oc.clone() };
		// The round's fee comes from other coins of the asset, so the order
		// keeps its whole amount: the set of them that leaves the least
		// change, as resting an order takes them.
		let (mut others, mut fee, mut change) = (vec![], order_fee, 0u64);
		if order_fee > 0 {
			self.free_when_short(a, order_fee)?;
			let coins = self.coins_to_give(a, super::places::Spend::Trade)?;
			let mut priced: Vec<(u64, u64)> = Vec::with_capacity(coins.len());
			for c in &coins {
				let (rc, h) = self.held(&c.row)?;
				priced.push((c.coin.value, refresh_fee(&schedule, c.coin.value, self.service_expiry(&rc, &h)?, now)));
			}
			let Some(pick) = least_change(&priced, order_fee, min, super::round::MAX_GIVEN - 1, 0) else {
				return Err(self.refresh_fee_uncovered(info, order, &row, oc.hops, order_fee, a, min, max_fee_ppm));
			};
			fee = order_fee + pick.iter().map(|&i| priced[i].1).sum::<u64>();
			change = pick.iter().map(|&i| priced[i].0).sum::<u64>() - fee;
			let mut coins: Vec<Option<In>> = coins.into_iter().map(Some).collect();
			others = pick.iter().map(|&i| coins[i].take().expect("each coin picked once")).collect();
		}
		let given_value = oc.value + others.iter().map(|c| c.coin.value).sum::<u64>();
		let bound = max_fee_ppm.unwrap_or(DEFAULT_MAX_FEE_PPM);
		if !fee_within(fee, given_value, bound) {
			return Err(Error::Refused(format!("refreshing order {} costs {} of asset {}, above the wallet's bound of {} ppm of the {} it gives \
				up (raise it with max_fee_ppm)", order, fee, a, bound, given_value)));
		}
		let mut gives = vec![row.leaf_id.clone()];
		gives.extend(others.iter().map(|c| c.row.leaf_id.clone()));
		let q = json!({
			"order": order, "coin": row.leaf_id, "holds": oc.value.to_string(), "keeps": oc.value.to_string(),
			"depth": oc.hops, "depth_limit": super::pay::depth_limit(info), "fills_left": policy.fills_left(),
			"fee": {"asset": a.to_string(), "amount": fee.to_string()}, "gives": gives, "change": change.to_string(),
		});
		Ok((q, OrderRefresh { row: r, order_coin, policy, others, fee, change }))
	}

	/// The refusal of a refresh of the wallet's resting order `order`, at
	/// coin `row` `hops` reassignments from a round, whose round's `fee` of
	/// `asset` no other live coin pays with change of none or at least
	/// `min`. Short of the operator's depth limit the order can be
	/// cancelled (`cancel-resting`). At it the operator co-signs no cancel
	/// out of a round (`depth_limit`), and a refresh that keeps the order
	/// cannot take the fee from the order's own coin (the operator goes on
	/// with the order only at a coin of the same value), so the way named is
	/// the plain refresh of that coin alone: it pays the fee from the coin
	/// and cancels the order into a leaf of the wallet's own, in a round.
	/// It is checked as that refresh checks it ([`Self::refresh_quote`]),
	/// and when it cannot go either the refusal says why.
	#[allow(clippy::too_many_arguments)]
	fn refresh_fee_uncovered(&self, info: &Value, order: &str, row: &CoinRow, hops: usize, fee: u64, asset: AssetId, min: u64,
		max_fee_ppm: Option<u64>) -> Error
	{
		let short = format!("refreshing order {} costs a round's fee of {} of asset {}, which the wallet pays from another coin of the asset \
			so the order keeps its whole amount, and its live coins of the asset hold none that pays it with change of none or at least {}",
			order, fee, asset, min);
		// The operator co-signs no spend out of a round whose new coin would
		// lie past its limit, as a cancel's would from a coin at it.
		let Some(limit) = super::pay::depth_limit(info).filter(|l| hops >= *l) else {
			return Error::Refused(format!("{}: receive some, or cancel the order (cancel-resting)", short));
		};
		let at = format!("the order's coin {} rests {} reassignments from a round, {} the operator's depth limit of {}, so the operator \
			co-signs no cancel of it out of a round", row.leaf_id, hops, if hops == limit { "at" } else { "past" }, limit);
		match self.refresh_quote_rows(vec![row.clone()], max_fee_ppm, false) {
			Ok(q) => {
				let paid = q.coins().first().and_then(|c| c["fee"].as_str()).unwrap_or("0").to_string();
				let after = q.after(&asset).unwrap_or(0);
				Error::Refused(format!("{}; {}: receive some, or cancel the order in the operator's next round with {}, which gives up \
					that coin alone, pays the round's fee of {} from it and leaves the wallet a leaf of its own of {}", short, at,
					self.spelling.refresh_of(&row.leaf_id, max_fee_ppm), paid, after))
			},
			Err(e) => Error::Refused(format!("{}; {}, and a refresh of that coin alone in the operator's next round, which would cancel \
				the order into a leaf of the wallet's own, is refused too ({}): receive some", short, at, e)),
		}
	}

	/// Refreshes the wallet's resting order `order` in the operator's next
	/// round and keeps it (see the [module documentation](self)): the same
	/// id, terms and amount at a fresh coin, a round's leaf, four fills
	/// ahead of it. With `shown` (an [`Self::order_refresh_resting_quote`]'s
	/// answer), only for the coins and the fee it showed. `sync` completes
	/// the participation and publishes the new coin.
	pub fn order_refresh_resting(&mut self, order: &str, max_fee_ppm: Option<u64>, shown: Option<&Value>) -> Result<Value, Error> {
		self.witnessed_now()?;
		let info = self.server_info()?;
		let (quote, plan) = self.order_refresh_plan(&info, order, max_fee_ppm)?;
		if let Some(s) = shown {
			for k in ["coin", "fee", "gives"] {
				if s[k] != quote[k] {
					return Err(Error::Refused(format!("the refresh's {} changed since it was shown: it is now {}", k, quote[k])));
				}
			}
		}
		let OrderRefresh { row: r, order_coin, policy, others, fee, change } = plan;
		let a = policy.terms().asset_a;
		// The new coin's leaf key and credit keys; its landed order is the
		// order's own, unchanged.
		let nonce = self.keys.owner_nonce()?;
		let owner = self.keys.leaf_xonly(&nonce)?;
		let mut credit_nonces = [[0u8; 32]; CREDIT_KEYS];
		let mut credits = [[0u8; 32]; CREDIT_KEYS];
		for i in 0..CREDIT_KEYS {
			credit_nonces[i] = self.keys.owner_nonce()?;
			credits[i] = self.keys.leaf_xonly(&credit_nonces[i])?.serialize();
		}
		let terms = OrderLeafTerms { landed: policy.landed, credits };
		terms.check(a, &owner, &self.operator).map_err(|e| Error::Refused(e.to_string()))?;
		self.store.put_nonce(&nonce, &owner.serialize(), "resting order")?;
		for (i, n) in credit_nonces.iter().enumerate() {
			self.store.put_nonce(n, &credits[i], "order credit")?;
		}
		let terms_json = order_terms_json(&terms);
		let value = order_coin.coin.value;
		let mut wanted = vec![Wanted::Leaf { asset: a, value, template: Template::Order3, owner, owner_nonce: nonce,
			exit_delay: self.exit_delay(), order: Some(terms), landing: None, channel: None }];
		let mut wanted_json = vec![json!({"nonce": hex(&nonce), "asset": a.to_string(), "value": value.to_string(), "order": terms_json})];
		if change > 0 {
			let (w, entry) = self.change_wanted(&info, a, change, "order refresh change")?;
			wanted.push(w);
			wanted_json.push(entry);
		}
		let fees = vec![(a, fee)];
		let coins: Vec<&In> = std::iter::once(&order_coin).chain(others.iter()).collect();
		let ids: Vec<LeafId> = coins.iter().map(|c| c.coin.id).collect();
		let id = participation_id(&self.genesis, &self.operator, &ids, &wanted, &fees, None);
		let mut inputs = vec![];
		for c in &coins {
			let k = self.coin_key(&c.row.owner_nonce)?;
			inputs.push(json!({"leaf_id": c.row.leaf_id, "attestation": hex(sign(&k, &id).as_ref())}));
		}
		let mut outputs = vec![];
		for w in &wanted {
			let mut j = w.json();
			if let Wanted::Leaf { owner_nonce, .. } = w {
				let k = self.keys.leaf(owner_nonce)?;
				j["leaf"]["key_proof"] = json!(hex(sign(&k, &key_proof_digest(&id)).as_ref()));
				let (mailbox, proof) = self.binding(&k)?;
				j["leaf"]["mailbox"] = json!(mailbox);
				j["leaf"]["mailbox_proof"] = json!(proof);
			}
			outputs.push(j);
		}
		let body = json!({"inputs": inputs, "outputs": outputs,
			"fees": fees.iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>()});
		let pid = hex(&id);
		let given: Vec<String> = coins.iter().map(|c| c.row.leaf_id.clone()).collect();
		let pending = json!({"participation": pid, "from": order_coin.row.leaf_id, "nonce": hex(&nonce),
			"credit_nonces": credit_nonces.iter().map(|n| hex(n)).collect::<Vec<_>>()});
		self.store.atomically(|s| {
			s.put_participation(&pid, &body.to_string(), &serde_json::to_string(&given).expect("strings"),
				&Value::Array(wanted_json.clone()).to_string())?;
			for l in &given {
				s.set_coin_state(l, "given", &format!("refresh of resting order {}", order))?;
			}
			let mut all: serde_json::Map<String, Value> = s.meta(REFRESHES)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
			all.insert(r.id.clone(), pending.clone());
			s.set_meta(REFRESHES, &Value::Object(all).to_string())?;
			s.set_resting(&r.id, None, "refreshing")
		})?;
		let answer = self.submit_participation_body(&pid, &body, &given)?;
		Ok(json!({"order": order, "state": "refreshing", "participation": pid, "answer_state": answer["state"], "coin": quote["coin"],
			"keeps": value.to_string(), "fee": quote["fee"], "gives": given, "change": change.to_string(),
			"note": self.spelling.say("refreshing: once the operator's round makes the order's new coin and is final, {sync} hands over the \
				forfeits and publishes it; the order then rests there under the same id")}))
	}

	/// Moves the refresh of resting order `r` on as far as `sync` takes it:
	/// once its participation is released and the wallet holds the new coin,
	/// publishes it, and the order goes on there; a participation that ended
	/// without its round leaves the order resting where it was.
	fn progress_refresh(&mut self, r: &RestingRow) -> Result<Option<Value>, Error> {
		let mut all: serde_json::Map<String, Value> = self.store.meta(REFRESHES)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let Some(x) = all.get(&r.id).cloned() else {
			self.store.set_resting(&r.id, None, "published")?;
			return Ok(None);
		};
		let pid = x["participation"].as_str().unwrap_or("").to_string();
		let order = r.order_leaf.clone().unwrap_or_else(|| r.id.clone());
		let state = self.store.participation(&pid)?.map(|p| p.4).unwrap_or_else(|| "gone".into());
		match state.as_str() {
			"released" => {},
			"submitting" | "pending" | "issued" | "forfeiting" => return Ok(None),
			other => {
				// A round that never ran gives the coin back, and the order
				// rests where it was; one that left the chain for good after
				// the forfeit was handed over keeps it, and the order is lost,
				// its value whole in that coin, which comes home by its exit.
				let exit = self.lost_exit(r)?;
				all.remove(&r.id);
				self.store.atomically(|s| {
					s.set_meta(REFRESHES, &Value::Object(all.clone()).to_string())?;
					s.set_resting(&r.id, None, if exit.is_some() { "lost" } else { "published" })
				})?;
				if let Some(exit) = exit {
					return Ok(Some(json!({"order": order, "state": "lost", "refreshed": false, "exit_coin": exit,
						"note": self.lost_words(&order, &exit)})));
				}
				return Ok(Some(json!({"order": order, "state": "resting", "refreshed": false, "note": format!("its refresh's participation \
					is {}: the order rests at its coin {} as before", other, x["from"].as_str().unwrap_or(""))})));
			},
		}
		let nonce = unhex32(x["nonce"].as_str().unwrap_or(""))?;
		let Some(leaf) = self.store.nonce(&nonce)?.and_then(|n| n.leaf_id) else { return Ok(None) };
		let fresh: Vec<String> = x["credit_nonces"].as_array().into_iter().flatten().filter_map(|n| n.as_str().map(String::from)).collect();
		let mut credit_nonces = r.credit_nonces.clone();
		credit_nonces.extend(fresh);
		let next = RestingRow { nonce, credit_nonces: credit_nonces.clone(), ..r.clone() };
		match self.publish_resting(&next, &leaf) {
			Ok(v) => {
				// An operator that keeps the order answers it by its id; one
				// that published the new coin as an order of its own names that.
				let served = v["order"].as_str().unwrap_or(&leaf).to_string();
				all.remove(&r.id);
				self.store.atomically(|s| {
					s.set_resting_keys(&r.id, &nonce, &credit_nonces)?;
					s.set_resting(&r.id, (served != order).then_some(served.as_str()), "published")?;
					s.set_meta(REFRESHES, &Value::Object(all.clone()).to_string())
				})?;
				Ok(Some(json!({"order": served, "state": v["state"], "refreshed": true, "coin": leaf, "value": v["value"],
					"kept_id": served == order})))
			},
			Err(e) => Ok(Some(json!({"order": order, "state": "refreshing", "coin": leaf, "unpublished": e.to_string()}))),
		}
	}

	/// What cancelling the wallet's resting order `order` would give back,
	/// before anything is signed: the coin it rests at, what that coin
	/// holds, the leaf of the wallet's own it becomes and the fee (the
	/// transfer's margins, in the asset the order sells).
	pub fn order_cancel_resting_quote(&mut self, order: &str) -> Result<Value, Error> {
		let (_, row) = self.resting_to_cancel(order)?;
		let (coin, holds) = (row.leaf_id.clone(), row.value);
		let (asset, value, fee) = self.respend_quote(vec![row])?;
		Ok(json!({"order": order, "coin": coin, "holds": holds.to_string(), "gets": {"asset": asset.to_string(), "amount": value.to_string()},
			"fee": {"asset": asset.to_string(), "amount": fee.to_string()}}))
	}

	/// Cancels the wallet's resting order `order` (the id the round's coin
	/// gave it): its current coin spent into a leaf of the wallet's own.
	/// With `shown` (an [`Self::order_cancel_resting_quote`]'s answer), only
	/// for the coin and the fee it showed.
	pub fn order_cancel_resting(&mut self, order: &str, shown: Option<&Value>) -> Result<Value, Error> {
		let (r, row) = self.resting_to_cancel(order)?;
		let leaf = row.leaf_id.clone();
		if let Some(s) = shown {
			let q = self.order_cancel_resting_quote(order)?;
			for k in ["coin", "gets", "fee"] {
				if s[k] != q[k] {
					return Err(Error::Refused(format!("the cancel's {} changed since it was shown: it is now {}", k, q[k])));
				}
			}
		}
		let done = self.respend_to_self(vec![row])?;
		self.store.set_resting(&r.id, None, "cancelled")?;
		Ok(json!({"order": order, "state": "cancelled", "coin": leaf, "transfer": done}))
	}
}

/// A fill of a resting order the wallet would make: the order's coin, its
/// plan, and the wallet's coins and what they pay.
struct RestingFill {
	oc: arca_covenant::ValidCoin,
	policy: OrderPolicy,
	plan: arca_covenant::order::OrderFillPlan,
	filled: u64,
	price: u64,
	fee: u64,
	change: u64,
	chosen: Vec<In>,
	asset_a: AssetId,
	asset_b: AssetId,
}

impl RestingFill {
	/// The fill as a quote shows it, with the order as it was served.
	fn quote(&self, order: &str, served: &Value) -> Value {
		json!({
			"order": order, "coin": self.oc.id.to_string(), "rests": self.oc.value.to_string(),
			"filled": self.filled.to_string(), "gets": {"asset": self.asset_a.to_string(), "amount": self.filled.to_string()},
			"paid": self.price.to_string(), "fee": {"asset": self.asset_b.to_string(), "amount": self.fee.to_string()},
			"change": self.change.to_string(), "remainder": self.plan.rest.as_ref().map(|r| r.value.to_string()),
			"gives": self.chosen.iter().map(|c| c.row.leaf_id.clone()).collect::<Vec<_>>(),
			"served": served,
		})
	}
}

/// The outputs of a fill of `plan`: the credit, the remainder for a part
/// fill, the taker's leaf of what it takes, and its change.
fn fill_outputs(plan: &arca_covenant::order::OrderFillPlan, p: &OrderPolicy, got: (&NewLeaf, u64), change: Option<(&NewLeaf, AssetId, u64)>,
	w: &Wallet) -> Vec<ExplicitOutput>
{
	let mut out = vec![plan.credit.clone()];
	out.extend(plan.rest.clone());
	out.push(ExplicitOutput::new(p.terms().asset_a, got.1, got.0.policy(w.operator, w.genesis).script_pubkey()));
	if let Some((l, asset, v)) = change {
		out.push(ExplicitOutput::new(asset, v, l.policy(w.operator, w.genesis).script_pubkey()));
	}
	out
}

/// The margin a fill leaves for its fee, as the operator prices it: from the
/// fill transaction's size with every input it spends.
fn fill_margin(oc: &arca_covenant::ValidCoin, plan: &arca_covenant::order::OrderFillPlan, chosen: &[In], outputs: &[ExplicitOutput],
	m: &Margins) -> Result<u64, Error>
{
	let dummy = Signature::from_slice(&[1; 64]).expect("64 bytes");
	let pair = Pair { operator: dummy, owner: dummy };
	let sized: Vec<ValidInput> = chosen.iter().map(|c| ValidInput { lock: None,
		coin: c.coin.clone(), checkpoint: c.coin.checkpoint(), checkpoint_value: c.checkpoint_value, checkpoint_pair: pair,
		reassignment_pair: pair,
	}).collect();
	let at = OutPoint::default();
	let u = arca_covenant::transfer::fill_tx(oc, &dummy, plan.rest.is_some(), &sized, outputs, at, &vec![at; sized.len()],
		&FeeSource::Reserve).map_err(|e| Error::Refused(e.to_string()))?;
	Ok(m.margin(u.tx.vsize()))
}

// Selection uses only the supplied pool and pure margin calculations, including
// when diagnosing coins an older maker cannot read.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn select_fill(pool: &[In], maker_reads: bool, exit_only: bool, asset_b: AssetId, price: u64, min: u64,
	order_expiry: u32, order_hops: usize, partial: bool, limit: Option<usize>,
	checkpoint: impl Fn(&arca_covenant::transfer::ValidCoin) -> Result<u64, Error>,
	fee_of: impl Fn(&[In]) -> Result<u64, Error>,
) -> Result<(Vec<In>, u64, Option<(u64, u64)>, u64, u64, u64), Error> {
	let mut chosen: Vec<In> = vec![];
	let mut kept = 0u64;
	let mut done = None;
	// An order an older build published names no format it reads: its
	// maker reads no coin record of the newer format.
	let mut unread = 0u64;
	let mut too_deep = 0u64;
	let mut no_exit = 0u64;
	for mut c in pool.iter().cloned() {
		if c.row.expiry < order_expiry {
			continue;
		}
		// A coin that would put the fill's coins past the depth limit (or,
		// for a part fill, what rests at it) is left out.
		let fits = if partial { part_fill_allowed(order_hops, c.coin.hops, limit) } else { limit.is_none_or(|l| 1 + c.coin.hops <= l) };
		if !fits {
			too_deep = too_deep.saturating_add(c.coin.value);
			continue;
		}
		if !maker_reads && c.row.record.first() == Some(&arca_covenant::transfer::COIN_RECORD_VERSION_EXIT) {
			unread = unread.saturating_add(c.coin.value);
			continue;
		}
		if exit_only && !c.coin.exit_allowed() {
			no_exit = no_exit.saturating_add(c.coin.value);
			continue;
		}
		if chosen.len() == super::round::MAX_GIVEN {
			return Err(Wallet::too_many_coins(asset_b, kept, price));
		}
		let cp = checkpoint(&c.coin)?;
		let Some(v) = c.coin.value.checked_sub(cp).filter(|v| *v > 0) else { continue };
		c.checkpoint_value = v;
		kept = kept.saturating_add(v);
		chosen.push(c);
		// Priced only once the coins hold the price: a fill of fewer does
		// not balance, and the next coin is taken first.
		if kept <= price {
			continue;
		}
		let fee = fee_of(&chosen)?;
		let need = price.saturating_add(fee);
		if let Some(change) = kept.checked_sub(need).filter(|c| *c == 0 || *c >= min) {
			done = Some((fee, change));
			break;
		}
	}
	Ok((chosen, kept, done, unread, too_deep, no_exit))
}

// As in choose(), diagnose compatibility only if selection succeeds with
// the format restriction lifted, including checkpoints, fees and change.
fn older_maker_refusal(asset: AssetId, filled: u64, covers: bool) -> Option<Error> {
	covers.then(|| Error::Refused(format!("the order's maker runs an older build, which reads no coin whose past holds a checkpoint \
		with its owner's exit, and the wallet's coins of asset {} that would pay this fill of {} are such coins: they pay it \
		once a round refreshes them (refresh-received), or once the maker updates; nothing was signed", asset, filled)))
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn older_maker_reason_requires_real_selection() {
		use elements::hashes::Hash as _;
		use arca_covenant::{Chain, LeafPolicy, MedianTime};
		use arca_covenant::transfer::ValidOrigin;
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let key = elements::secp256k1_zkp::Keypair::from_secret_key(
			&elements::secp256k1_zkp::Secp256k1::new(),
			&elements::secp256k1_zkp::SecretKey::from_slice(&[1; 32]).unwrap()).x_only_public_key().0;
		let leaf = LeafPolicy { lock_landing: None, owner: key, operator: key, salt: [0; 32],
			chain: Chain::new(elements::BlockHash::all_zeros()), exit_delay: RelativeTime::from_units(1).unwrap(),
			htlc: None, order: None, landing: None, channel: None, v2: false, claim: None, lock: None };
		for (value, covers) in [(1400, true), (1050, false), (1150, false), (1250, false), (900, false)] {
			let coin = In {
				row: super::super::store::CoinRow { leaf_id: "test".into(), owner_nonce: [0; 32],
					kind: "transfer".into(), asset: asset.to_string(), value,
					record: vec![arca_covenant::transfer::COIN_RECORD_VERSION_EXIT], salt: [0; 32],
					state: "live".into(), note: String::new(), expiry: 2000, bases: vec![], spent_by: None },
				coin: arca_covenant::transfer::ValidCoin { id: LeafId::compute(&[1; 32], &[], &[2; 32]), leaf: leaf.clone(),
					asset, value, sweep: None, expiry: MedianTime::from_consensus(2_000_000_000).unwrap(), hops: 1,
					origin: ValidOrigin::Transfer { inputs: vec![], outputs: vec![], index: 0 } },
				checkpoint_value: 0, lock: None,
			};
			// Use the production selection loop with fixed checkpoint and fill fees.
			// 1050 fails the checkpoint, 1150 the fee, 1250 the minimum change.
			let pool = [coin];
			let select = |reads| select_fill(&pool, reads, false, asset, 1000, 100, 1500, 0, false, Some(4),
				|_| Ok(100), |_| Ok(100)).unwrap();
			let restricted = select(Wallet::reads_exit_format(&json!({"reads": [1]})));
			assert!(restricted.2.is_none());
			assert_eq!(restricted.3, value);
			let unrestricted = select(true);
			assert_eq!(unrestricted.2.is_some(), covers, "value {value}");
			let refusal = older_maker_refusal(asset, 1000, unrestricted.2.is_some());
			if covers {
				let reason = refusal.unwrap().to_string();
				assert!(reason.contains("older build"));
				assert!(!reason.contains("keep 0 past their checkpoints"));
			} else {
				assert!(refusal.is_none(), "insufficient funds must not blame the maker: {value}");
			}
		}
	}

	/// A pass of `sync` in slices that stops among its resting orders leaves
	/// the fills to the slice that ends the step: a fill still unanswered is
	/// sent again, and named in the step's answer, once a pass, and the
	/// fills' order coins are delegated once. At a budget of 0, an order a
	/// slice.
	#[test]
	fn a_resting_step_stopped_among_its_orders_sends_its_fills_again_once() {
		let mut w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1");
		for n in 1..=2u8 {
			w.store.put_resting(&RestingRow { id: format!("{:02x}", n).repeat(32), nonce: [n; 32], terms: "{}".into(), amount: 1_000,
				credit_nonces: vec![], order_leaf: Some(format!("{:02x}", 0x10 + n).repeat(32)), state: "published".into() }).unwrap();
		}
		// A fill the wallet sent and has no answer to: sent again only on a
		// witness, which an operator not reached never gives.
		let order = "aa".repeat(32);
		w.store.set_meta(PENDING_FILLS, &json!([{"body": {"order": order}, "given": []}]).to_string()).unwrap();
		let slices = super::super::slice::step_in_slices_for_tests(&mut w, |w| {
			let out = w.progress_resting().unwrap();
			(out, w.slice_cut(), w.store.meta(FILLS_DELEGATED).unwrap().is_some())
		});
		assert_eq!(slices.len(), 2, "an order a slice: {:?}", slices);
		assert_eq!(slices[0], (vec![], true, false), "the slice stopped among the orders sends no fill again and delegates nothing");
		let (last, cut, delegated) = &slices[1];
		assert!(!cut && *delegated, "the slice that ends the step does both");
		assert_eq!(last.len(), 1, "the fill, once: {:?}", last);
		assert_eq!(last[0]["fill_of"], json!(order));
		assert!(last[0]["answer"]["error"].is_string(), "{}", last[0]);
	}

	#[test]
	fn order_states_are_read_once_each_in_reads_of_at_most_a_hundred() {
		let mut ask: Vec<String> = (0..113).map(|i| format!("{:064x}", i)).collect();
		// The wallet's own orders asked again by id, one in capitals.
		ask.extend((0..10).map(|i| format!("{:064x}", i)));
		ask.push(format!("{:064X}", 10u32));
		let reads = order_state_reads(&ask);
		assert_eq!(reads.iter().map(|r| r.len()).collect::<Vec<_>>(), vec![100, 13]);
		let all: Vec<&String> = reads.iter().flatten().collect();
		assert_eq!(all.len(), 113, "each order once");
		assert!(reads.iter().all(|r| r.len() <= ORDERS_PER_READ));
		assert!(order_state_reads(&[]).is_empty(), "nothing asked, nothing read");
		assert_eq!(order_state_reads(&ask[..100]).len(), 1, "a hundred in one read");
	}

	/// The maker's shape on the testnet: one large coin (the last change)
	/// first, then a cancelled order's own coin of the level's size. The walk
	/// rests the order from the large coin, fronting its change again; the
	/// least change rests it from the cancelled coin, with none.
	#[test]
	fn an_order_rests_from_the_coin_that_leaves_the_least_change() {
		let min = 2_700_301;
		let coins = [(300_000_000_000_000, 0), (4_837_672_668_351, 0), (6_000_000_000_000, 0)];
		assert_eq!(least_change(&coins, 4_837_672_668_351, min, 64, 1), Some(vec![1]), "the cancelled order's coin, no change");
		// No coin of the size: the smallest that covers, not the largest.
		assert_eq!(least_change(&coins, 5_000_000_000_000, min, 64, 1), Some(vec![2]));
		// A pair that holds it exactly beats one coin with change.
		let coins = [(9_000_000, 0), (6_000_000, 0), (4_000_000, 0)];
		assert_eq!(least_change(&coins, 10_000_000, 1, 64, 2), Some(vec![1, 2]));
		// Change below the smallest leaf is never made: a set that would leave
		// it is passed over for one that leaves none or enough.
		let coins = [(10_000_001, 0), (10_000_000 + 5_000_000, 0)];
		assert_eq!(least_change(&coins, 10_000_000, 2_700_301, 64, 2), Some(vec![1]));
		// Nothing holds it.
		assert_eq!(least_change(&[(5, 0), (6, 0)], 100, 1, 64, 2), None);
	}

	/// The refresh fee counts: each coin pays its own, so a coin of exactly the
	/// order no longer holds it once it is charged, and the least change is
	/// that coin and the smallest coin that pays the fee.
	#[test]
	fn the_least_change_counts_each_coins_refresh_fee() {
		let coins = [(50_000_000, 500), (1_000_000, 10), (1_000, 1)];
		// Alone the order's coin is short by its fee; with the 1,000 coin it
		// leaves 1,000 - 10 - 1 = 989.
		assert_eq!(least_change(&coins, 1_000_000, 1, 64, 1), Some(vec![1, 2]));
		// A smallest leaf above 989 leaves only the large coin.
		assert_eq!(least_change(&coins, 1_000_000, 1_000, 64, 1), Some(vec![0]));
	}

	/// The walk's own set is kept when nothing leaves less, and no set is
	/// larger than a participation may give up.
	#[test]
	fn the_least_change_keeps_the_walk_and_the_bound() {
		let coins = [(7, 0), (7, 0), (7, 0)];
		assert_eq!(least_change(&coins, 14, 1, 64, 2), Some(vec![0, 1]), "ties go to the walk's order");
		let many: Vec<(u64, u64)> = (0..10).map(|_| (10, 0)).collect();
		assert_eq!(least_change(&many, 50, 1, 4, 5), None, "five coins needed, four allowed");
		assert_eq!(least_change(&many, 40, 1, 4, 4).map(|s| s.len()), Some(4));
	}

	/// When the operator reports an order `lost` with `exit_coin`,
	/// `refresh-resting` and `cancel-resting` refuse with the lost message
	/// naming `exit_coin` (never "has no coin yet"), and `resting_orders`
	/// surfaces both `state: "lost"` and `exit_coin`.
	#[test]
	fn lost_order_surfaces_exit_coin_across_refresh_cancel_and_listing() {
		use elements::hashes::Hash as _;
		let exit_coin = "bb".repeat(32);
		let order_id = "aa".repeat(32);
		let rem_coin = "cc".repeat(32);
		let server = super::super::wallet::operator_answering(json!({
			"orders": [{
				"order": order_id,
				"state": "lost",
				"coin": rem_coin,
				"value": "700000",
				"fills_left": 3,
				"fills": [],
				"hops": 1,
				"whole_only": false,
				"terms": {},
				"exit_coin": exit_coin,
			}],
			"fills": {"refresh_keeps_order": true},
		}));
		let dir = std::env::temp_dir().join(format!("arca-resting-unit-{}-lost", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE),
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		let operator = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		for (k, v) in [
			("server", server.as_str()), ("node_url", "http://127.0.0.1:1/"), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &elements::BlockHash::all_zeros().to_string()), ("chain_name", "elementsregtest"),
			("operator", &operator.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		// Nonce has no leaf_id (as after the refresh round was lost), so
		// without the lost_exit check this would fail with "has no coin yet".
		let nonce = [0x33u8; 32];
		store.put_nonce(&nonce, &operator.serialize(), "resting order").unwrap();
		store.put_resting(&super::super::store::RestingRow {
			id: "rest-1".into(), nonce, terms: "{}".into(), amount: 1_000_000,
			credit_nonces: vec![], order_leaf: Some(order_id.clone()), state: "published".into(),
		}).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		let err_cancel = w.order_cancel_resting_quote(&order_id).unwrap_err().to_string();
		assert!(err_cancel.contains("is lost") && err_cancel.contains(&exit_coin), "cancel refusal: {}", err_cancel);
		assert!(!err_cancel.contains("has no coin yet"), "cancel refusal: {}", err_cancel);

		let err_refresh = w.order_refresh_plan(&json!({"fills": {"refresh_keeps_order": true}}), &order_id, None)
			.err().expect("refused").to_string();
		assert!(err_refresh.contains("is lost") && err_refresh.contains(&exit_coin), "refresh refusal: {}", err_refresh);

		let listed = w.resting_orders(&[], false).unwrap();
		let op = &listed["orders"][0]["operator"];
		assert_eq!(op["state"], json!("lost"), "{}", listed);
		assert_eq!(op["exit_coin"], json!(exit_coin), "operator view must include exit_coin: {}", listed);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A wallet whose one coin is its resting order, four reassignments from
	/// a round ([`order_at_depth`]).
	struct DeepOrder {
		w: Wallet,
		/// The order's id: its round leaf.
		order: String,
		/// The coin the order rests at now.
		coin: String,
		asset: AssetId,
		/// Each participation posted to the operator, as posted.
		posted: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
		dir: std::path::PathBuf,
	}

	/// A wallet holding resting order `order` of 10,000,000 of X for Y, made
	/// in a round, filled in part (4,000,000) by a taker whose coin of Y lay
	/// three reassignments from its board, so that what rests again
	/// (6,000,000 of X) is four from a round. The wallet holds no other coin.
	/// Its operator publishes `depth_limit` and a refresh fee of 1,000 ppm
	/// (6,000 for the order's coin), keeps an order through a refresh, and
	/// takes every participation posted to it. Every coin's record is
	/// signed and checked as the operator's would be.
	fn order_at_depth(tag: &str, depth_limit: usize) -> DeepOrder {
		use std::io::{BufRead, BufReader, Read, Write};
		use elements::confidential;
		use elements::hashes::Hash as _;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		use arca_covenant::order::SeqdexVersion;
		use arca_covenant::transfer::{FillCoin, FillLeaf, OrderFill};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::{MedianTime, TransferInput};
		use super::super::pay::tests::{make_coin_at_depth, mock_pay_node};

		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let op_kp = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let (x, y) = (AssetId::from_slice(&[9; 32]).unwrap(), AssetId::from_slice(&[10; 32]).unwrap());
		let (_, genesis) = mock_pay_node(vec![], None);
		let chain = arca_covenant::Chain::new(genesis);
		let now = 1_800_000_000u32;
		let delay = RelativeTime::from_units(254).unwrap();
		let policy = arca_covenant::WalletPolicy::new(chain, op, MedianTime::from_consensus(now).unwrap());

		// The taker's coin of Y, three reassignments from its board.
		let (taker_rec, taker, board_tx, taker_nonce) = make_coin_at_depth(&keys, &op_kp, genesis, y, 30_000_000, 3, 0x40);
		let taker_kp = keys.leaf(&taker_nonce).unwrap();

		// The order's leaf in its round.
		let order_nonce = [0xa2; 32];
		let maker_kp = keys.leaf(&order_nonce).unwrap();
		let maker = maker_kp.x_only_public_key().0;
		let refund_key = keys.leaf_xonly(&[0xa7; 32]).unwrap();
		let refund_spk = elements::script::Builder::new().push_int(1).push_slice(&refund_key.serialize()).into_script();
		let terms = OrderLeafTerms {
			landed: SeqdexOrder { terms: OrderTerms { asset_a: x, asset_b: y, rate_num: 2, rate_den: 1, min_lot: 1_000_000 },
				maker: sha256(refund_spk.as_bytes()), expiry: now + 30 * 86_400, refund_key, version: SeqdexVersion::V2 },
			credits: [[0xa3u8; 32], [0xa4; 32], [0xa5; 32], [0xa6; 32]].map(|n| keys.leaf_xonly(&n).unwrap().serialize()),
		};
		let issuance = elements::TxIn {
			previous_output: OutPoint::new(elements::Txid::from_byte_array([0xa8; 32]), 0),
			asset_issuance: elements::AssetIssuance { asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK, asset_entropy: [0xa9; 32],
				amount: confidential::Value::Explicit(1), inflation_keys: confidential::Value::Null, ..Default::default() },
			..Default::default()
		};
		let token = issuance.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, delay, vec![MedianTime::from_consensus(now + 29 * 86_400).unwrap()]).unwrap();
		let preimage = [0xaa; 32];
		let tree = Tree::build(TreeParams { asset: x, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000 },
			&[LeafSpec { claim: None, template: Template::Order3, owner: maker, value: 10_000_000, owner_nonce: order_nonce,
				operator_nonce: [0xab; 32], exit_delay: delay, unlock_hash: sha256(&preimage), htlc: None, order: Some(terms), landing: None,
				channel: None }]).unwrap();
		let round_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![issuance], output: vec![
			tree.batch_output().txout(),
			elements::TxOut { asset: confidential::Asset::Explicit(token), value: confidential::Value::Explicit(1),
				nonce: confidential::Nonce::Null, script_pubkey: schedule.clock0_script_pubkey(), witness: Default::default() },
		] };
		let leaf = tree.record(0);
		let valid_leaf = leaf.validate(&round_tx, &policy, &maker, &order_nonce).unwrap();
		let auth_at = MedianTime::from_consensus(leaf.schedule.expiries()[0].to_consensus_u32().min(now) - 3_600).unwrap();
		let auths = super::super::round::NewValid::Tree(valid_leaf).sign_auths(&maker_kp, auth_at);
		let order_rec = CoinRecord::Leaf { record: leaf, preimage, auths };
		let order_coin = order_rec.validate(std::slice::from_ref(&round_tx), &policy, &maker, &order_nonce).unwrap();
		assert_eq!(order_coin.hops, 0, "a round's leaf");

		// The taker's part fill, which the operator signs: the maker's
		// credit, the order resting again, the taker's X and change of Y.
		let op_policy = order_coin.leaf.order_policy().unwrap();
		let plan = op_policy.plan(order_coin.value, 4_000_000).unwrap();
		let theirs = |n: u8| NewLeaf { lock_landing: None, lock: None, v2: false, owner: keys.leaf_xonly(&[n; 32]).unwrap(), owner_nonce: [n; 32],
			creator_nonce: [n.wrapping_add(1); 32], exit_delay: delay, htlc: None, landing: None };
		let outputs = vec![plan.credit.clone(), plan.rest.clone().expect("a part fill"),
			ExplicitOutput::new(x, 4_000_000, theirs(0xb1).policy(op, chain).script_pubkey()),
			ExplicitOutput::new(y, taker.value - plan.credit.value - 2_000, theirs(0xb3).policy(op, chain).script_pubkey())];
		let txouts: Vec<_> = outputs.iter().map(|o| o.txout()).collect();
		let digest = op_policy.fill_digest(order_coin.value, &txouts).unwrap();
		let cp = taker.checkpoint();
		let cp_out = ExplicitOutput::new(taker.asset, taker.value, cp.script_pubkey());
		let m_cp = taker.leaf.collab_message(taker.asset, taker.value, std::slice::from_ref(&cp_out)).unwrap();
		let m_fill = cp.collab_message(taker.asset, taker.value, &outputs).unwrap();
		let rest_rec = CoinRecord::Fill(Box::new(FillCoin {
			fill: OrderFill { order: order_rec, signature: sign(&op_kp, &digest), partial: true, outputs,
				inputs: vec![TransferInput { lock: None, exit: false, coin: taker_rec, checkpoint_value: taker.value,
					checkpoint: Pair { operator: sign(&op_kp, &m_cp.digest), owner: sign(&taker_kp, &m_cp.digest) },
					reassignment: Pair { operator: sign(&op_kp, &m_fill.digest), owner: sign(&taker_kp, &m_fill.digest) } }] },
			index: 1, leaf: FillLeaf::Rest { owner_nonce: order_nonce },
		}));
		let rest = rest_rec.validate(&[round_tx.clone(), board_tx.clone()], &policy, &maker, &order_nonce).unwrap();
		assert_eq!((rest.hops, rest.value), (4, 6_000_000), "one past the taker's coin");

		let (node, _) = mock_pay_node(vec![round_tx.clone(), board_tx.clone()], Some((x, 100_000_000)));
		let floors: Vec<Value> = [x, y].iter().map(|a| json!({"asset": a.to_string(), "floor_per_kvb": "1000"})).collect();
		let info = json!({
			"genesis_hash": genesis.to_string(), "operator": op.to_string(),
			"assets": [{"asset": x.to_string(), "min_leaf": "1000"}, {"asset": y.to_string(), "min_leaf": "1000"}],
			"fees": {"floors": floors, "margin_multiple": 4, "max_margin_multiple": 25, "refresh_ppm": 1_000, "refresh_base": "0"},
			"fills": {"refresh_keeps_order": true},
			"depth_limit": depth_limit,
			"signer_record": Value::Null,
		});
		let posted: std::sync::Arc<std::sync::Mutex<Vec<Value>>> = Default::default();
		let (posted_bg, op_bg) = (posted.clone(), op_kp);
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				let _ = reader.read_exact(&mut body);
				let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let answer = if first.contains("/v1/info") {
					info.clone()
				} else if first.contains("/v1/witness") {
					let nonce = unhex32(body["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis), 0, &end, &nonce);
					json!({"end": {"entry": 0, "hash": hex(&end), "signature": hex(arca_covenant::sign::sign_digest(&op_bg, &digest, &[1; 32]).as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null})
				} else if first.contains("/v1/challenge") {
					json!({"challenge": hex(&[0xaa; 32])})
				} else if first.contains("/v1/mailbox_read") {
					json!({"messages": [], "notices": [], "next_after": "0"})
				} else if first.contains("/v1/order_state") {
					json!({"orders": []})
				} else if first.contains("/v1/submit_participation") {
					posted_bg.lock().unwrap().push(body);
					json!({"state": "pending"})
				} else {
					json!({})
				};
				let answer = answer.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					answer.len(), answer);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-resting-unit-{}-{}", std::process::id(), tag));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let coin = rest.id.to_string();
		store.put_nonce(&order_nonce, &maker.serialize(), "resting order").unwrap();
		store.use_nonce(&order_nonce, &coin).unwrap();
		store.put_coin(&CoinRow { leaf_id: coin.clone(), owner_nonce: order_nonce, kind: "fill".into(), asset: x.to_string(),
			value: rest.value, record: rest_rec.to_bytes().unwrap(), salt: rest.leaf.salt, state: "live".into(), note: String::new(),
			expiry: rest.expiry.to_consensus_u32(), bases: vec![round_tx.txid().to_string(), board_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		let order = order_coin.id.to_string();
		store.put_resting(&RestingRow { id: format!("rest-{}", tag), nonce: order_nonce, terms: "{}".into(), amount: 10_000_000,
			credit_nonces: vec![], order_leaf: Some(order.clone()), state: "published".into() }).unwrap();
		drop(store);
		let w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		assert!(is_order_coin(&w.store.coin(&coin).unwrap().unwrap()), "the order's coin");
		DeepOrder { w, order, coin, asset: x, posted, dir }
	}

	/// arca #957: a resting order whose coin is at the operator's depth limit
	/// (an operator that lowered its limit to where the order rests, as the
	/// testnet's run lowers it from 5 to 4), whose refresh that keeps it
	/// finds no other coin of the asset to pay the round's fee. The operator
	/// co-signs no cancel of it out of a round there (`depth_limit`), so the
	/// refusal never sends the maker to `cancel-resting`: it names the plain
	/// refresh of the order's coin, by its id and as the command line takes
	/// it (`arca refresh --leaf <coin>`), with what it costs and leaves. And
	/// that refresh goes: the command's own calls (a quote of the coin
	/// named, then the participation) give up the order's coin alone for a
	/// plain leaf of the wallet's own, the fee paid from it, in a round,
	/// where no depth limit counts. Where that refresh cannot go either (a
	/// fee above the bound asked), the refusal says why and names neither.
	#[test]
	fn an_order_at_the_depth_limit_short_of_a_fee_coin_is_told_to_refresh_its_coin() {
		let _serial = super::super::chain::gap_serial();
		let mut d = order_at_depth("957-at-limit", 4);
		let (order, coin) = (d.order.clone(), d.coin.clone());
		let quoted = d.w.order_refresh_resting_quote(&order, None).unwrap_err().to_string();
		assert!(!quoted.contains("cancel-resting"), "never the cancel the operator refuses here: {}", quoted);
		assert!(quoted.contains(&format!("refreshing order {} costs a round's fee of 6000 of asset {}", order, d.asset)), "{}", quoted);
		assert!(quoted.contains(&format!("the order's coin {} rests 4 reassignments from a round, at the operator's depth limit of 4", coin)),
			"{}", quoted);
		assert!(quoted.contains(&format!("receive some, or cancel the order in the operator's next round with a refresh naming coin {}, \
			which gives up that coin alone, pays the round's fee of 6000 from it and leaves the wallet a leaf of its own of 5994000",
			coin)), "{}", quoted);

		// The command line names the command it takes, with the coin's id;
		// the refresh itself refuses as its quote does, posting nothing.
		d.w.spell(super::super::wallet::Spelling::command_line("arca"));
		let refused = d.w.order_refresh_resting(&order, None, None).unwrap_err().to_string();
		assert!(refused.contains(&format!("with `arca refresh --leaf {}`, which gives up that coin alone", coin)), "{}", refused);
		assert!(!refused.contains("cancel-resting"), "{}", refused);
		assert!(d.posted.lock().unwrap().is_empty(), "nothing posted");
		assert_eq!(d.w.store.coin(&coin).unwrap().unwrap().state, "live");

		// A bound below what that refresh costs: it is refused too, and said
		// so, with no way named that cannot go.
		let bound = d.w.order_refresh_resting_quote(&order, Some(500)).unwrap_err().to_string();
		assert!(bound.contains("is refused too") && bound.contains("1000 ppm") && bound.ends_with(": receive some"), "{}", bound);
		assert!(!bound.contains("cancel-resting") && !bound.contains("refresh --leaf"), "{}", bound);

		// `arca refresh --leaf <coin>` (`Cmd::Participate`): the quote of the
		// coin named, then the participation. It gives up the order's coin
		// alone for a plain leaf of 5,994,000, the fee of 6,000 paid from it.
		let q = d.w.refresh_quote(std::slice::from_ref(&coin), None).unwrap();
		assert_eq!((q.coins().len(), q.coins()[0]["leaf_id"].as_str(), q.coins()[0]["fee"].as_str()), (1, Some(coin.as_str()), Some("6000")));
		let made = d.w.participate(q, None).unwrap();
		let posted = d.posted.lock().unwrap().clone();
		assert_eq!(posted.len(), 1, "one participation: {}", made);
		let p = &posted[0];
		let gives: Vec<&str> = p["inputs"].as_array().unwrap().iter().map(|i| i["leaf_id"].as_str().unwrap()).collect();
		assert_eq!(gives, [coin.as_str()], "the order's coin alone: {}", p);
		let wants = p["outputs"].as_array().unwrap();
		assert_eq!(wants.len(), 1, "{}", p);
		assert_eq!((wants[0]["leaf"]["asset"].as_str(), wants[0]["leaf"]["value"].as_str()), (Some(d.asset.to_string().as_str()), Some("5994000")),
			"{}", p);
		assert!(wants[0]["leaf"].get("order").is_none() && wants[0]["leaf"]["template"] != "order-3", "a plain leaf: {}", p);
		assert_eq!(p["fees"], json!([{"asset": d.asset.to_string(), "amount": "6000"}]), "{}", p);
		assert_eq!(made["participations"][0]["state"], "pending", "{}", made);
		assert_eq!(d.w.store.coin(&coin).unwrap().unwrap().state, "given", "the order's coin, in the round");
		let _ = std::fs::remove_dir_all(&d.dir);
	}

	/// arca #957: one reassignment short of the operator's depth limit the
	/// same order can still be cancelled out of a round (its cancel's coin
	/// lands at the limit, which the operator co-signs), and the refusal of
	/// its refresh says so as it always has.
	#[test]
	fn an_order_short_of_the_depth_limit_short_of_a_fee_coin_is_told_to_cancel() {
		let _serial = super::super::chain::gap_serial();
		let mut d = order_at_depth("957-short", 5);
		let quoted = d.w.order_refresh_resting_quote(&d.order, None).unwrap_err().to_string();
		assert_eq!(quoted, format!("refused: refreshing order {} costs a round's fee of 6000 of asset {}, which the wallet pays from another \
			coin of the asset so the order keeps its whole amount, and its live coins of the asset hold none that pays it with change of \
			none or at least 1000: receive some, or cancel the order (cancel-resting)", d.order, d.asset));
		assert!(d.posted.lock().unwrap().is_empty());
		let _ = std::fs::remove_dir_all(&d.dir);
	}

	#[test]
	fn resting_fill_plan_decodes_order_resting_on_htlc4_ancestor_past_decode_gate() {
		use arca_covenant::transfer::{FillCoin, FillLeaf, OrderFill, Transfer, TransferInput};
		use arca_covenant::{BoardRecord, CoinRecord, ExplicitOutput, LockLanding, LockSpend, LockTerms, MedianTime, NewLeaf, Template};
		let mut w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1");
		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let kp = |b: u8| elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let (a, b) = (AssetId::from_slice(&[7; 32]).unwrap(), AssetId::from_slice(&[8; 32]).unwrap());
		let delay = RelativeTime::from_units(10).unwrap();
		let timeout = MedianTime::from_consensus(2_000_000_000).unwrap();
		let dummy_sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&[1; 64]).unwrap();
		let dummy_pair = arca_covenant::spend::Pair { operator: dummy_sig, owner: dummy_sig };
		let board = CoinRecord::Board(BoardRecord {
			template: Template::Board1, owner: kp(1), owner_nonce: [1; 32], operator_nonce: [2; 32],
			exit_delay: delay, asset: a, value: 100_000, chain: w.genesis, operator: w.operator, landing: None,
		});
		let htlc4 = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: board.clone(), checkpoint_value: 99_000, checkpoint: dummy_pair, reassignment: dummy_pair,
				exit: false, lock: None,
			}],
			outputs: vec![ExplicitOutput::new(a, 98_000, elements::Script::new())],
			index: 0,
			leaf: NewLeaf {
				owner: kp(2), owner_nonce: [3; 32], creator_nonce: [4; 32], exit_delay: delay,
				htlc: None, landing: None, v2: false,
				lock: Some(LockTerms { payment_hash: [5; 32], timeout, refunder: kp(3), refund_delay: RelativeTime::from_units(20).unwrap() }),
				lock_landing: Some(LockLanding { payee_program: [6; 20], payer_program: [7; 20], asset: a, min_value: 97_000 }),
			},
		}));
		let fill = CoinRecord::Fill(Box::new(FillCoin {
			fill: OrderFill {
				order: board, signature: dummy_sig, partial: true,
				inputs: vec![TransferInput {
					coin: htlc4, checkpoint_value: 97_000, checkpoint: dummy_pair, reassignment: dummy_pair,
					exit: false, lock: Some(LockSpend::Refund),
				}],
				outputs: vec![
					ExplicitOutput::new(b, 10_000, elements::Script::new()),
					ExplicitOutput::new(a, 50_000, elements::Script::new()),
				],
			},
			index: 1,
			leaf: FillLeaf::Rest { owner_nonce: [8; 32] },
		}));
		assert!(fill.has_htlc_4());
		let order_json = json!({
			"asset": a.to_string(),
			"owner": hex(&kp(4).serialize()),
			"salt": hex(&[9; 32]),
			"exit_delay_units": delay.units(),
			"terms": {
				"asset_b": b.to_string(),
				"rate_num": "1",
				"rate_den": "1",
				"min_lot": "1000",
				"maker": hex(&[10; 32]),
				"expiry": timeout.to_consensus_u32(),
				"refund_key": hex(&kp(5).serialize()),
				"credits": [hex(&kp(6).serialize()), hex(&kp(7).serialize()), hex(&kp(8).serialize()), hex(&kp(9).serialize())],
			},
			"record": hex(&fill.to_bytes().unwrap()),
		});
		let leaf = NewLeaf {
			owner: kp(10), owner_nonce: [11; 32], creator_nonce: [12; 32], exit_delay: delay,
			htlc: None, landing: None, v2: false, lock: None, lock_landing: None,
		};
		let err = w.resting_fill_plan(&json!({}), "ord-htlc4", &order_json, Some(10_000), &leaf, &leaf).err().expect("missing base tx");
		let msg = err.to_string();
		assert!(!msg.contains("not enabled"), "htlc-4 decode gate removed: {}", msg);
		assert!(msg.contains("ord-htlc4") || msg.contains("cannot reach") || msg.contains("node"), "reached post-decode chain/record resolution: {}", msg);
	}

	/// `delegate_fills` skips already-delegated order coins directly from
	/// `f.fill.order.terms()` without invoking `held(&row)` or making any node
	/// RPCs, while still resolving and recording undelegated fills normally.
	#[test]
	fn delegate_fills_skips_already_delegated_without_chain_rpc() {
		let _serial = super::super::chain::gap_serial();
		let mut d = order_at_depth("delegate-skip", 4);
		// Pre-mark the fill's order coin as already delegated and keep the live
		// HTTP 200 mock node so any RPC increments `calls().0`.
		let done = BTreeSet::from([d.order.clone()]);
		d.w.store.set_meta(FILLS_DELEGATED, &serde_json::to_string(&done).unwrap()).unwrap();
		let before_reqs = d.w.chain.calls().0;
		let out = d.w.delegate_fills().unwrap();
		assert!(out.is_empty(), "already-delegated fill produces no output: {:?}", out);
		assert_eq!(d.w.chain.calls().0, before_reqs, "already-delegated fill must make zero node RPCs");
		assert!(d.posted.lock().unwrap().is_empty());

		// Also verify against a live TCP listener counting connections that zero
		// transport attempts are made when all fills are already in FILLS_DELEGATED.
		let tcp_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
		let tcp_hits_srv = tcp_hits.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let probe_url = format!("http://{}", listener.local_addr().unwrap());
		listener.set_nonblocking(true).unwrap();
		d.w.chain = super::super::chain::ChainSource::new(&probe_url, None, None, None);
		let out_probe = d.w.delegate_fills().unwrap();
		assert!(out_probe.is_empty());
		if listener.accept().is_ok() {
			tcp_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		}
		assert_eq!(tcp_hits.load(std::sync::atomic::Ordering::SeqCst), 0, "must open zero TCP connections for already-delegated fills");

		// A fresh fixture with an empty FILLS_DELEGATED evaluates the fill via
		// `held(&row)` (making live node RPCs) and records `d2.order` in FILLS_DELEGATED.
		let _ = std::fs::remove_dir_all(&d.dir);
		let mut d2 = order_at_depth("delegate-eval", 4);
		let before_eval = d2.w.chain.calls().0;
		let out2 = d2.w.delegate_fills().unwrap();
		assert!(out2.is_empty(), "order with no release nodes is marked done without server post: {:?}", out2);
		assert!(d2.w.chain.calls().0 > before_eval, "undelegated fill must still resolve via live chain");
		let stored_done: BTreeSet<String> = d2.w.store.meta(FILLS_DELEGATED).unwrap()
			.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		assert!(stored_done.contains(&d2.order), "undelegated fill must still be evaluated and recorded in FILLS_DELEGATED");
		// Repeating immediately now hits the fast path with zero additional RPCs.
		let after_eval = d2.w.chain.calls().0;
		assert!(d2.w.delegate_fills().unwrap().is_empty());
		assert_eq!(d2.w.chain.calls().0, after_eval, "second pass must make zero additional node RPCs");
		let _ = std::fs::remove_dir_all(&d2.dir);
	}

	#[test]
	fn non_exit_coin_reason_requires_real_selection_and_skips_to_exit_capable_coin() {
		use elements::hashes::Hash as _;
		use arca_covenant::claim::LapseTerms;
		use arca_covenant::transfer::ValidOrigin;
		use arca_covenant::{Chain, LeafPolicy, MedianTime};

		let asset = AssetId::from_slice(&[0x17; 32]).unwrap();
		let key = elements::secp256k1_zkp::Keypair::from_secret_key(
			&elements::secp256k1_zkp::Secp256k1::new(),
			&elements::secp256k1_zkp::SecretKey::from_slice(&[1; 32]).unwrap(),
		).x_only_public_key().0;
		let plain_leaf = LeafPolicy {
			lock_landing: None, owner: key, operator: key, salt: [0; 32],
			chain: Chain::new(elements::BlockHash::all_zeros()), exit_delay: RelativeTime::from_units(1).unwrap(),
			htlc: None, order: None, landing: None, channel: None, v2: false, claim: None, lock: None,
		};
		let claim_leaf = LeafPolicy {
			claim: Some(LapseTerms {
				deadline: MedianTime::from_consensus(2_100_000_000).unwrap(),
				pin: [2; 32], asset, min_value: 500, vest: None,
			}),
			..plain_leaf.clone()
		};
		assert!(plain_leaf.claim.is_none());
		let make_in = |id: u8, value: u64, leaf: LeafPolicy| In {
			row: super::super::store::CoinRow {
				leaf_id: format!("{:02x}", id).repeat(32), owner_nonce: [id; 32],
				kind: "batch".into(), asset: asset.to_string(), value,
				record: vec![1], salt: [id; 32], state: "live".into(), note: String::new(),
				expiry: 2000, bases: vec![], spent_by: None,
			},
			coin: arca_covenant::transfer::ValidCoin {
				id: LeafId::compute(&[id; 32], &[], &[2; 32]), leaf, asset, value, sweep: None,
				expiry: MedianTime::from_consensus(2_000_000_000).unwrap(), hops: 0,
				origin: ValidOrigin::Transfer { inputs: vec![], outputs: vec![], index: 0 },
			},
			checkpoint_value: 0, lock: None,
		};

		for (value, covers) in [(1400, true), (1050, false), (1150, false), (1250, false), (900, false)] {
			let pool = [make_in(1, value, claim_leaf.clone())];
			let restricted = select_fill(&pool, true, true, asset, 1000, 100, 1500, 0, false, Some(4),
				|_| Ok(100), |_| Ok(100)).unwrap();
			assert!(restricted.2.is_none());
			assert_eq!(restricted.5, value);
			let unrestricted = select_fill(&pool, true, false, asset, 1000, 100, 1500, 0, false, Some(4),
				|_| Ok(100), |_| Ok(100)).unwrap();
			assert_eq!(unrestricted.2.is_some(), covers, "value {value}");
		}

		// When an exit-capable coin sits behind a `claim-1` coin in the pool,
		// `exit_only` skips the `claim-1` coin and selects the exit-capable coin.
		let mixed = [make_in(1, 1400, claim_leaf), make_in(2, 1500, plain_leaf)];
		let picked = select_fill(&mixed, true, true, asset, 1000, 100, 1500, 0, false, Some(4),
			|_| Ok(100), |_| Ok(100)).unwrap();
		assert_eq!(picked.2, Some((100, 300)));
		assert_eq!(picked.0.len(), 1);
		assert!(picked.0[0].coin.exit_allowed());
		assert_eq!(picked.5, 1400);
	}

	/// With `require_checkpoint_exit` on, `order_fill_resting_quote` and
	/// `order_fill_resting` refuse when the taker's only covering coin cannot
	/// take a checkpoint exit (`claim-1`) without persisting nonces, `sending`
	/// state or `PENDING_FILLS` (and without withdrawing a `claim-1` refresh),
	/// skip `claim-1` when an exit-capable coin covers the fill, and succeed
	/// with `claim-1` when `require_checkpoint_exit` is off.
	#[test]
	fn resting_fill_quote_and_fill_enforce_checkpoint_exit_on_taker_coins() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::{Arc, Mutex};
		use elements::confidential;
		use elements::hashes::Hash as _;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		use arca_covenant::order::SeqdexVersion;
		use arca_covenant::transfer::{FillCoin, FillLeaf, OrderFill};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::{ClockSchedule, Lapse, MedianTime, TransferInput};
		use super::super::pay::tests::{give_up_in_refresh, mock_pay_node, store_rows};

		let _serial = super::super::chain::gap_serial();
		let taker_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let maker_mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
		let taker_keys = super::super::keys::Keys::new(taker_mnemonic, 0, 1).unwrap();
		let maker_keys = super::super::keys::Keys::new(maker_mnemonic, 0, 1).unwrap();
		let op_kp = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x37; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let (x, y) = (AssetId::from_slice(&[0x41; 32]).unwrap(), AssetId::from_slice(&[0x42; 32]).unwrap());
		let (_, genesis) = mock_pay_node(vec![], None);
		let chain = arca_covenant::Chain::new(genesis);
		let now = 1_800_000_000u32;
		let delay = RelativeTime::from_units(254).unwrap();
		let policy = arca_covenant::WalletPolicy::new(chain, op, MedianTime::from_consensus(now).unwrap());

		// Maker's resting `order-3` coin selling 1,000,000 X for Y at 1:1.
		let order_nonce = [0xa1; 32];
		let maker_kp = maker_keys.leaf(&order_nonce).unwrap();
		let maker_owner = maker_kp.x_only_public_key().0;
		let refund_key = maker_keys.leaf_xonly(&[0xa2; 32]).unwrap();
		let refund_spk = elements::script::Builder::new().push_int(1).push_slice(&refund_key.serialize()).into_script();
		let order_expiry = now + 29 * 86_400;
		let terms = OrderLeafTerms {
			landed: SeqdexOrder {
				terms: OrderTerms { asset_a: x, asset_b: y, rate_num: 1, rate_den: 1, min_lot: 100_000 },
				maker: sha256(refund_spk.as_bytes()), expiry: order_expiry + 86_400, refund_key, version: SeqdexVersion::V2,
			},
			credits: [[0xa3u8; 32], [0xa4; 32], [0xa5; 32], [0xa6; 32]].map(|n| maker_keys.leaf_xonly(&n).unwrap().serialize()),
		};
		let order_issuance = elements::TxIn {
			previous_output: OutPoint::new(elements::Txid::from_byte_array([0xa8; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK, asset_entropy: [0xa9; 32],
				amount: confidential::Value::Explicit(1), inflation_keys: confidential::Value::Null, ..Default::default()
			},
			..Default::default()
		};
		let order_token = order_issuance.issuance_ids().0;
		let order_sched = ClockSchedule::new(order_token, op, delay, vec![MedianTime::from_consensus(order_expiry).unwrap()]).unwrap();
		let order_pre = [0xaa; 32];
		let order_tree = Tree::build(TreeParams {
			asset: x, chain, schedule: order_sched.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
		}, &[LeafSpec {
			claim: None, template: Template::Order3, owner: maker_owner, value: 1_000_000, owner_nonce: order_nonce,
			operator_nonce: [0xab; 32], exit_delay: delay, unlock_hash: sha256(&order_pre), htlc: None,
			order: Some(terms), landing: None, channel: None,
		}]).unwrap();
		let order_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO, input: vec![order_issuance],
			output: vec![
				order_tree.batch_output().txout(),
				ExplicitOutput::new(order_token, 1, order_sched.clock0_script_pubkey()).txout(),
			],
		};
		let order_leaf = order_tree.record(0);
		let valid_order_leaf = order_leaf.validate(&order_tx, &policy, &maker_owner, &order_nonce).unwrap();
		let auth_at = MedianTime::from_consensus(now - 3_600).unwrap();
		let order_auths = super::super::round::NewValid::Tree(valid_order_leaf).sign_auths(&maker_kp, auth_at);
		let order_rec = CoinRecord::Leaf { record: order_leaf, preimage: order_pre, auths: order_auths };
		let order_coin = order_rec.validate(std::slice::from_ref(&order_tx), &policy, &maker_owner, &order_nonce).unwrap();
		let order_id = order_coin.id.to_string();

		let build_taker_coin = |value: u64, expiry: u32, seed: u8, claim: bool|
			-> (CoinRecord, arca_covenant::ValidCoin, elements::Transaction, [u8; 32])
		{
			let nonce = [seed; 32];
			let kp = taker_keys.leaf(&nonce).unwrap();
			let owner = kp.x_only_public_key().0;
			let pre = [seed.wrapping_add(1); 32];
			let lapse = claim.then(|| Lapse {
				deadline: MedianTime::from_consensus(expiry - 86_400).unwrap(),
				allowance: 1_000,
				return_script: elements::Script::new_v0_wpkh(&elements::WPubkeyHash::all_zeros()),
				vest: None,
			});
			let issuance = elements::TxIn {
				previous_output: OutPoint::new(elements::Txid::from_byte_array([seed; 32]), 0),
				asset_issuance: elements::AssetIssuance {
					asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK, asset_entropy: [seed.wrapping_add(33); 32],
					amount: confidential::Value::Explicit(1), inflation_keys: confidential::Value::Null, ..Default::default()
				},
				..Default::default()
			};
			let token = issuance.issuance_ids().0;
			let sched = ClockSchedule::new(token, op, delay, vec![MedianTime::from_consensus(expiry).unwrap()]).unwrap();
			let tree = Tree::build(TreeParams {
				asset: y, chain, schedule: sched.clone(), burn: false, delegated_reclaim: false, radix: 4,
				reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
			}, &[LeafSpec {
				claim: lapse, template: if claim { Template::Claim1 } else { Template::Vtxo1 },
				owner, value, owner_nonce: nonce, operator_nonce: [seed.wrapping_add(2); 32],
				exit_delay: delay, unlock_hash: sha256(&pre), htlc: None, order: None, landing: None, channel: None,
			}]).unwrap();
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO, input: vec![issuance],
				output: vec![tree.batch_output().txout(), ExplicitOutput::new(token, 1, sched.clock0_script_pubkey()).txout()],
			};
			let rec_leaf = tree.record(0);
			let valid_l = rec_leaf.validate(&tx, &policy, &owner, &nonce).unwrap();
			let auths = super::super::round::NewValid::Tree(valid_l).sign_auths(&kp, auth_at);
			let rec = CoinRecord::Leaf { record: rec_leaf, preimage: pre, auths };
			let valid = rec.validate(std::slice::from_ref(&tx), &policy, &owner, &nonce).unwrap();
			assert_eq!(valid.exit_allowed(), !claim);
			(rec, valid, tx, nonce)
		};

		// `claim_coin` has a LATER expiry than `vtxo_coin` so `spendable` sorts `claim_coin` FIRST!
		let (claim_rec, claim_val, claim_tx, claim_nonce) = build_taker_coin(500_000, now + 38 * 86_400, 0x21, true);
		let (claim_ref_rec, claim_ref_val, claim_ref_tx, claim_ref_nonce) = build_taker_coin(500_000, now + 38 * 86_400, 0x25, true);
		let (vtxo_rec, vtxo_val, vtxo_tx, vtxo_nonce) = build_taker_coin(450_000, now + 32 * 86_400, 0x29, false);

		let all_txs = vec![order_tx.clone(), claim_tx.clone(), claim_ref_tx.clone(), vtxo_tx.clone()];
		let (node, _) = mock_pay_node(all_txs.clone(), None);
		let served_order = json!({
			"order": order_id,
			"state": "resting",
			"coin": order_id,
			"asset": x.to_string(),
			"value": "1000000",
			"owner": hex(&maker_owner.serialize()),
			"salt": hex(&order_coin.leaf.salt),
			"exit_delay_units": delay.units(),
			"terms": order_terms_json(&terms),
			"record": hex(&order_rec.to_bytes().unwrap()),
			"maker_reads": arca_covenant::RECORD_FORMATS,
		});
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"checkpoint_exit": true,
			"assets": [
				{"asset": x.to_string(), "min_leaf": "1000"},
				{"asset": y.to_string(), "min_leaf": "1000"},
			],
			"fees": {
				"floors": [
					{"asset": x.to_string(), "floor_per_kvb": Value::Null},
					{"asset": y.to_string(), "floor_per_kvb": Value::Null},
				],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});

		let known: Arc<Mutex<std::collections::BTreeMap<String, CoinRecord>>> = Arc::new(Mutex::new(std::collections::BTreeMap::from([
			(claim_val.id.to_string(), claim_rec.clone()),
			(claim_ref_val.id.to_string(), claim_ref_rec.clone()),
			(vtxo_val.id.to_string(), vtxo_rec.clone()),
		])));
		let fill_calls = Arc::new(AtomicUsize::new(0));
		let withdraw_calls = Arc::new(AtomicUsize::new(0));
		let last_fill: Arc<Mutex<Option<Value>>> = Default::default();
		let (fill_bg, withdraw_bg, last_bg, info_bg, served_bg, known_bg, txs_bg, order_rec_bg, order_coin_bg, op_bg) = (
			fill_calls.clone(), withdraw_calls.clone(), last_fill.clone(), info.clone(), served_order.clone(),
			known.clone(), all_txs.clone(), order_rec.clone(), order_coin.clone(), op_kp,
		);
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let chain = arca_covenant::Chain::new(genesis);
			let op = op_bg.x_only_public_key().0;
			let policy = arca_covenant::WalletPolicy::new(chain, op, MedianTime::from_consensus(now).unwrap());
			let op_order_policy = order_coin_bg.leaf.order_policy().unwrap();
			for mut stream in listener.incoming().flatten() {
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut body);
				}
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let answer = if first.contains("/v1/info") {
					info_bg.clone()
				} else if first.contains("/v1/witness") {
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let digest = super::super::client::record_end_digest(&chain, 0, &[0; 32], &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_bg, &digest, &[1; 32]);
					json!({"end": {"entry": 0, "hash": hex(&[0; 32]), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null})
				} else if first.contains("/v1/order_state") {
					json!({"orders": [served_bg]})
				} else if first.contains("/v1/withdraw_participation") {
					withdraw_bg.fetch_add(1, Ordering::SeqCst);
					json!({"state": "void", "inputs": []})
				} else if first.contains("/v1/participation_status") {
					json!({"state": "pending", "attempt": 0})
				} else if first.contains("/v1/order_fill") {
					fill_bg.fetch_add(1, Ordering::SeqCst);
					*last_bg.lock().unwrap() = Some(req.clone());
					let filled: u64 = req["filled"].as_str().unwrap().parse().unwrap();
					let checkpoint_exit = req["checkpoint_exit"] == json!(true);
					let fplan = op_order_policy.plan(order_coin_bg.value, filled).unwrap();
					let mut explicit = vec![fplan.credit.clone()];
					explicit.extend(fplan.rest.clone());
					let mut taker_leaves = vec![];
					for o in req["outputs"].as_array().unwrap() {
						let asset_o = AssetId::from_str(o["asset"].as_str().unwrap()).unwrap();
						let val_o: u64 = o["value"].as_str().unwrap().parse().unwrap();
						let nl = NewLeaf {
							lock_landing: None, lock: None, v2: false, htlc: None, landing: None,
							owner: parse_key(&o["owner"], "owner").unwrap(),
							owner_nonce: unhex32(o["owner_nonce"].as_str().unwrap()).unwrap(),
							creator_nonce: unhex32(o["creator_nonce"].as_str().unwrap()).unwrap(),
							exit_delay: RelativeTime::from_units(o["exit_delay_units"].as_u64().unwrap() as u16).unwrap(),
						};
						explicit.push(ExplicitOutput::new(asset_o, val_o, nl.policy(op, chain).script_pubkey()));
						taker_leaves.push(nl);
					}
					let mut resolved_ins = vec![];
					let mut sigs = vec![];
					let mut in_recs = vec![];
					for inp in req["inputs"].as_array().unwrap() {
						let lid = inp["leaf_id"].as_str().unwrap();
						let cpv: u64 = inp["checkpoint_value"].as_str().unwrap().parse().unwrap();
						let cp_sig = Signature::from_slice(&unhex(inp["checkpoint_sig"].as_str().unwrap()).unwrap()).unwrap();
						let re_sig = Signature::from_slice(&unhex(inp["reassignment_sig"].as_str().unwrap()).unwrap()).unwrap();
						let rec = known_bg.lock().unwrap().get(lid).unwrap().clone();
						let val = rec.resolve(&txs_bg, &policy).unwrap();
						resolved_ins.push((val, cpv));
						sigs.push((cp_sig, re_sig));
						in_recs.push((rec, cpv));
					}
					let tplan = TransferPlan {
						locks: vec![], checkpoint_exit, inputs: resolved_ins, outputs: explicit.clone(),
					};
					let mut named = vec![order_coin_bg.output().txout()];
					named.extend((0..tplan.inputs.len()).map(|j| tplan.checkpoint_output(j).txout()));
					let mut fill_inputs = vec![];
					for (k, ((rec, cpv), (owner_cp, owner_re))) in in_recs.into_iter().zip(sigs).enumerate() {
						let op_cp = sign(&op_bg, &tplan.checkpoint_message(k).unwrap().digest);
						let op_re = sign(&op_bg, &tplan.checkpoint(k).message_in(k as u32 + 1, &named, &explicit).unwrap().digest);
						fill_inputs.push(TransferInput {
							lock: None, exit: tplan.exit(k), coin: rec, checkpoint_value: cpv,
							checkpoint: Pair { operator: op_cp, owner: owner_cp },
							reassignment: Pair { operator: op_re, owner: owner_re },
						});
					}
					let txouts: Vec<_> = explicit.iter().map(|o| o.txout()).collect();
					let fill_sig = sign(&op_bg, &op_order_policy.fill_digest(order_coin_bg.value, &txouts).unwrap());
					let base_idx = 1 + usize::from(fplan.rest.is_some());
					let mut out_json = vec![];
					for (i, nl) in taker_leaves.into_iter().enumerate() {
						let idx = (base_idx + i) as u8;
						let rec = CoinRecord::Fill(Box::new(FillCoin {
							fill: OrderFill {
								order: order_rec_bg.clone(), signature: fill_sig, partial: fplan.rest.is_some(),
								inputs: fill_inputs.clone(), outputs: explicit.clone(),
							},
							index: idx, leaf: FillLeaf::New(nl),
						}));
						let valid = rec.resolve(&txs_bg, &policy).unwrap();
						out_json.push(json!({"leaf_id": valid.id.to_string(), "record": hex(&rec.to_bytes().unwrap())}));
					}
					json!({"transfer_id": "fill-1", "outputs": out_json})
				} else {
					json!({})
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					answer.len(), answer);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-resting-unit-{}-762", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), taker_mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		drop(store);
		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let put = |w: &Wallet, rec: &CoinRecord, val: &arca_covenant::ValidCoin, tx: &elements::Transaction, nonce: [u8; 32]| {
			let id = val.id.to_string();
			let owner = taker_keys.leaf_xonly(&nonce).unwrap();
			w.store.put_nonce(&nonce, &owner.serialize(), "batch").unwrap();
			w.store.use_nonce(&nonce, &id).unwrap();
			w.store.put_tx(&tx.txid().to_string(), &elements::encode::serialize(tx), "base").unwrap();
			w.store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: nonce, kind: "batch".into(), asset: val.asset.to_string(),
				value: val.value, record: rec.to_bytes().unwrap(), salt: val.leaf.salt,
				state: "live".into(), note: String::new(), expiry: val.expiry.to_consensus_u32(),
				bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		};
		put(&w, &claim_rec, &claim_val, &claim_tx, claim_nonce);
		put(&w, &claim_ref_rec, &claim_ref_val, &claim_ref_tx, claim_ref_nonce);
		let ref_pid = hex(&[0x88; 32]);
		give_up_in_refresh(&w, &ref_pid, &[claim_ref_val.id.to_string()], y);

		// 1. Taker holds only `claim-1` coins and requires checkpoint exit:
		//    both quote and fill refuse naming the `claim-1` coin, with zero
		//    store mutations, zero refresh withdrawals, and zero `order_fill` calls.
		let state_rows = |w: &Wallet| -> Vec<String> {
			store_rows(w).into_iter().filter(|r| !r.starts_with("tx: ")).collect()
		};
		w.require_checkpoint_exit(Some(true)).unwrap();
		let _ = w.server_info().unwrap();
		let before = state_rows(&w);
		let claim_id = claim_val.id.to_string();
		let err_q = w.order_fill_resting_quote(&order_id, Some(200_000)).unwrap_err();
		assert!(err_q.to_string().contains("require-checkpoint-exit") && err_q.to_string().contains(&claim_id), "{}", err_q);
		let err_f = w.order_fill_resting(&order_id, Some(200_000), None).unwrap_err();
		assert!(err_f.to_string().contains("require-checkpoint-exit") && err_f.to_string().contains(&claim_id), "{}", err_f);
		assert_eq!(state_rows(&w), before, "refused fill must persist zero nonces or pending fills");
		assert_eq!(withdraw_calls.load(Ordering::SeqCst), 0, "must not withdraw pending refresh of claim-1 coins");
		assert_eq!(fill_calls.load(Ordering::SeqCst), 0);

		// 2. Add an exit-capable `vtxo-1` coin (with earlier expiry than `claim-1`,
		//    so `claim-1` still sorts ahead of it in `coins_to_give`): quote and fill
		//    skip `claim-1`, spend `vtxo-1` with `checkpoint_exit: true`, and leave
		//    `claim-1` untouched.
		put(&w, &vtxo_rec, &vtxo_val, &vtxo_tx, vtxo_nonce);
		let q = w.order_fill_resting_quote(&order_id, Some(200_000)).unwrap();
		assert_eq!(q["gives"], json!([vtxo_val.id.to_string()]), "quote must skip claim-1 and select exit-capable vtxo-1");
		let filled = w.order_fill_resting(&order_id, Some(200_000), Some(&q)).unwrap();
		assert_eq!(filled["gives"], json!([vtxo_val.id.to_string()]));
		assert_eq!(fill_calls.load(Ordering::SeqCst), 1);
		assert_eq!(last_fill.lock().unwrap().as_ref().unwrap()["checkpoint_exit"], json!(true));
		assert_eq!(w.store.coin(&claim_id).unwrap().unwrap().state, "live", "claim-1 coin remains live");
		let got_id = filled["answer"]["coins"][0]["leaf_id"].as_str().unwrap();
		let got_bytes = w.store.coin(got_id).unwrap().unwrap().record;
		assert_eq!(got_bytes[0], arca_covenant::transfer::COIN_RECORD_VERSION_EXIT);
		let CoinRecord::Fill(fc) = CoinRecord::from_bytes(&got_bytes).unwrap() else { panic!("expected fill record") };
		assert!(fc.fill.inputs.iter().all(|i| i.exit), "every checkpoint of the fill has its owner's exit");

		// 3. With `require_checkpoint_exit` off and only `claim-1` live, the fill succeeds.
		w.require_checkpoint_exit(Some(false)).unwrap();
		let q_off = w.order_fill_resting_quote(&order_id, Some(200_000)).unwrap();
		assert_eq!(q_off["gives"], json!([claim_id]));
		let filled_off = w.order_fill_resting(&order_id, Some(200_000), Some(&q_off)).unwrap();
		assert_eq!(filled_off["gives"], json!([claim_id]));
		assert_eq!(fill_calls.load(Ordering::SeqCst), 2);
		let got_off_id = filled_off["answer"]["coins"][0]["leaf_id"].as_str().unwrap();
		let CoinRecord::Fill(fc_off) = CoinRecord::from_bytes(&w.store.coin(got_off_id).unwrap().unwrap().record).unwrap() else {
			panic!("expected fill record");
		};
		assert!(!fc_off.fill.inputs[0].exit, "claim-1 checkpoint has no exit when require_checkpoint_exit is off");

		let _ = std::fs::remove_dir_all(&dir);
	}
}
