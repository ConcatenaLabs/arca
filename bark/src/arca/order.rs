//! Orders the wallet places on the chain: an ordinary SeqDEX order, made from
//! the wallet's leaves, that rests with its maker offline and is filled by
//! anyone.
//!
//! A maker who holds only leaves places an order by offboarding exactly the
//! order's amount into the address its terms make: a participation gives up
//! leaves of the asset the order sells and wants one offboard output, paying
//! SeqDEX's fill covenant for those terms (two leaves under the NUMS point,
//! FILL and REFUND), and a change leaf where the coins hold more. The
//! operator's round pays the offboard output, hash-locked; `sync` hands over
//! the forfeits once the round is final; the operator then unlocks it with the
//! preimage, and the order rests at that unlock's output 0, holding exactly its
//! amount, an ordinary on-chain order as SeqDEX's makers make them. Should the
//! operator not unlock it within [`UNLOCK_GRACE_SECONDS`] of the wallet holding
//! the preimage, the wallet unlocks it itself.
//!
//! From there the order is consensus and nothing else: anyone fills it under
//! FILL, an Arca taker through the operator's fill round (`take`), and each
//! fill pays the maker's credit at output `2k` and leaves the rest resting at
//! `2k+1` under the identical script. The credit is paid to a plain key: by
//! default the order's own key ([`super::keys::Keys::order`]), whose key-path
//! output the wallet scans and `board` spends. A program the wallet holds as
//! an Arca script is refused as the credit's program: a pair of rebindable
//! signatures over one credit would spend every other credit of the same
//! value under that script, and the filler chooses each credit's value. The
//! maker takes back what rests unfilled with the REFUND once the chain has
//! passed the order's `expiry_locktime`, a median time.
//!
//! Where an order rests, what filled it and what it was paid are read from the
//! chain each time they are asked for ([`Wallet::orders`]), never kept: a
//! rollback that takes a fill out of the chain takes it out of what the
//! wallet says. A leaf cannot carry this order itself: SeqDEX's FILL needs no
//! signature and no delay, so a fill, cancel or refresh made in the tree
//! could be undone by the maker bringing the leaf on the chain first. An
//! order that rests in the tree is an `order-3` leaf instead
//! ([`super::resting`]), whose fills take the operator's signature and whose
//! landing waits out an exit delay.

use std::str::FromStr;

use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, OutPoint, Script, Transaction, Txid};
use serde_json::{json, Value};

use arca_covenant::fill::FillOrder;
use arca_covenant::script::witness_program;
use arca_covenant::spend::FeeSource;
use arca_covenant::{ExplicitOutput, LeafId, OffboardPolicy, RelativeTime};

use super::chain::{hex, unhex, unhex32};
use super::client::{key_proof_digest, participation_id, Wanted};
use super::keys::{ORDERS, RECEIVE};
use super::pay::In;
use super::round::{fee_within, refresh_fee, schedule_of, DEFAULT_MAX_FEE_PPM};
use super::take::offboard_fee;
use super::wallet::{amount, sign, Wallet};
use super::{random32, Error};

/// How long, beyond the operator's order margin (`info.fills`), an order's
/// REFUND must lie ahead when it is placed: an hour, for its round, its
/// forfeits and its unlock. A take is refused within the margin of an
/// order's REFUND, so an order refundable sooner could never be taken.
pub const PLACE_MARGIN_SECONDS: u32 = 3_600;

/// How long after the wallet holds the preimage of its order's offboard
/// it leaves the unlock to the operator, by the chain's median time.
pub const UNLOCK_GRACE_SECONDS: u32 = 600;

/// How long an offer the wallet hands out for SeqDEX's relay lasts at most:
/// six days, within the relay's seven.
pub const RELAY_OFFER_SECONDS: u64 = 6 * 86_400;

/// The operator's order margin a relay offer ends before the REFUND opens,
/// unless the operator publishes another (`info.fills`): six hours, as a
/// take of the order is refused within it.
const ORDER_MARGIN_SECONDS: u64 = 21_600;

/// The least `expiry_locktime` read as a median time; below it a lock is a
/// height, which an order the wallet places never carries.
const TIME_LOCKS_FROM: u32 = 500_000_000;

/// What a maker asks: sell `amount` of `sell` for `want`, `rate_num` atoms of
/// `want` for every `rate_den` atoms of `sell` (each fill's price rounded up),
/// in fills of at least `min_lot`, refundable once the chain's median time
/// passes `expiry`, its credits paid to `maker_prog` (the order's own key
/// unless named).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderAsk {
	pub sell: AssetId,
	pub amount: u64,
	pub want: AssetId,
	pub rate_num: u64,
	pub rate_den: u64,
	pub min_lot: u64,
	pub expiry: u32,
	pub maker_prog: Option<[u8; 32]>,
}

/// An order's placement, planned: the coins given up, the fee, its parts,
/// and the change.
struct Plan {
	coins: Vec<In>,
	fee: u64,
	margin: u64,
	change: u64,
}

/// What the chain says of an order placed.
struct Standing {
	/// `waiting`, `in_round`, `not_placed`, `unlocking`, `resting`,
	/// `filled`, `refunded` or `spent`.
	state: &'static str,
	/// Where it rests now, and what it holds there.
	at: Option<(OutPoint, u64)>,
	/// True when the order rests under the pre-issuance-guard scriptPubKey.
	legacy: bool,
	fills: Vec<Value>,
	note: Option<String>,
}

fn outpoint_text(op: &OutPoint) -> String {
	format!("{}:{}", op.txid, op.vout)
}

fn parse_outpoint(s: &str) -> Result<OutPoint, Error> {
	let (t, v) = s.split_once(':').ok_or_else(|| Error::Store(format!("an outpoint {:?}", s)))?;
	Ok(OutPoint::new(Txid::from_str(t).map_err(|e| Error::Store(e.to_string()))?, v.parse().map_err(|_| Error::Store(format!("an outpoint {:?}", s)))?))
}

/// The program of `spk` when it is a version 1 witness program of 32 bytes.
fn v1_program(spk: &Script) -> Option<[u8; 32]> {
	match witness_program(spk) {
		Some((1, p)) => p.try_into().ok(),
		_ => None,
	}
}

impl Wallet {
	/// What placing `ask` would cost, before anything is signed, written or
	/// asked of the operator but its published fees: the coins given up, the
	/// fee (each coin's refresh fee, the offboard's fee by the sold asset's
	/// schedule, and the margin the offboard output holds for its unlock),
	/// the change, and the order's full price. Refuses what [`Self::order_place`]
	/// refuses for the same reason.
	pub fn order_quote(&mut self, ask: &OrderAsk, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let _quote = self.quoting();
		let info = self.server_info()?;
		let q = self.order_plan(&info, ask, max_fee_ppm).map(|(q, _)| q);
		self.quoted(q)
	}

	fn order_plan(&mut self, info: &Value, ask: &OrderAsk, max_fee_ppm: Option<u64>) -> Result<(Value, Plan), Error> {
		let (a, b) = (ask.sell, ask.want);
		if a == b {
			return Err(Error::Refused(format!("an order sells one asset for another: it sells and wants asset {}", a)));
		}
		if let Some(p) = ask.maker_prog {
			self.check_maker_prog(&p)?;
		}
		// The terms, with a stand-in for the keys the order gets when it is
		// placed: no check below reads them.
		let terms = FillOrder { asset_a: a, asset_b: b, rate_num: ask.rate_num, rate_den: ask.rate_den,
			maker_prog: ask.maker_prog.unwrap_or([2; 32]), min_lot: ask.min_lot, expiry_locktime: ask.expiry, maker_x: [2; 32] };
		terms.check_arithmetic(ask.amount).map_err(|e| Error::Refused(e.to_string()))?;
		if ask.amount < ask.min_lot {
			return Err(Error::Refused(format!("an order of {} is below its own min_lot of {}: no fill of it could be made", ask.amount,
				ask.min_lot)));
		}
		// SeqDEX's relay lists a covenant order only at an exact price for
		// the whole of it: rate_num × amount = rate_den × want_amount.
		if (ask.amount as u128 * ask.rate_num as u128) % ask.rate_den as u128 != 0 {
			return Err(Error::Refused(format!("{} at {}/{} is no whole number of atoms of asset {}: SeqDEX's relay lists an order only when \
				rate_num × amount is a multiple of rate_den; place an amount that makes it one", ask.amount, ask.rate_num, ask.rate_den, b)));
		}
		// The REFUND: a median time, far enough ahead for a take.
		if ask.expiry < TIME_LOCKS_FROM {
			return Err(Error::Refused(format!("an expiry of {} is a height: an order the wallet places is refundable from a median time \
				(500,000,000 and above), which no anchor rollback moves", ask.expiry)));
		}
		let now = self.now()?.to_consensus_u32();
		let margin_s = info["fills"]["order_margin_seconds"].as_u64().unwrap_or(21_600) as u32;
		let earliest = now.saturating_add(margin_s).saturating_add(PLACE_MARGIN_SECONDS);
		if ask.expiry < earliest {
			return Err(Error::Refused(format!("the order would be refundable from median time {}, and the operator takes no take of an order \
				refundable within {} s: name an expiry of at least {} (the chain's median time is {})", ask.expiry, margin_s, earliest, now)));
		}
		Self::min_leaf(info, b)?;
		let min = Self::min_leaf(info, a)?;
		let schedule = schedule_of(info, a);
		// The margin the round's offboard output holds for its unlock, as the
		// operator prices it: the unlock's size does not depend on the keys.
		let m = self.margins(info, a)?;
		let probe = OffboardPolicy { unlock_hash: [0; 32], destination: ExplicitOutput::new(a, ask.amount, terms.script_pubkey()),
			operator: self.operator, reclaim_delay: RelativeTime::from_units(1).map_err(|e| Error::Refused(e.to_string()))? };
		let margin = probe.unlock_margin(m.floor, m.multiple);
		let offboard = offboard_fee(&schedule, ask.amount).saturating_add(margin);
		// The coins, furthest from their exit date first and the largest
		// first among one date, until they hold the amount and the fee, with
		// no change or change of at least the operator's smallest leaf.
		// A coin given up in a refresh that waits is taken back first when
		// the live coins fall short.
		self.free_when_short(a, ask.amount.saturating_add(offboard))?;
		let mut chosen: Vec<In> = vec![];
		let (mut total, mut refresh) = (0u64, 0u64);
		let mut done = None;
		for c in self.coins_to_give(a, super::places::Spend::Pay)? {
			if chosen.len() == super::round::MAX_GIVEN {
				return Err(Self::too_many_coins(a, total, ask.amount.saturating_add(refresh).saturating_add(offboard)));
			}
			let (record, held) = self.held(&c.row)?;
			let expiry = self.service_expiry(&record, &held)?;
			refresh = refresh.saturating_add(refresh_fee(&schedule, c.coin.value, expiry, now));
			total = total.saturating_add(c.coin.value);
			chosen.push(c);
			let fee = refresh.saturating_add(offboard);
			if let Some(change) = total.checked_sub(ask.amount.saturating_add(fee)).filter(|c| *c == 0 || *c >= min) {
				done = Some((fee, change));
				break;
			}
		}
		let Some((fee, change)) = done else {
			let need = ask.amount.saturating_add(refresh).saturating_add(offboard);
			// Coins the wallet holds as its own that a round must refresh or
			// make final first (arriving, not final yet, given up in its own
			// round): said so, naming them, as an offboard does, since an
			// order gives its coins up in a round the same way.
			let held = self.round_first(info, a, super::places::Spend::Pay, None, super::pay::Reads::ALL)?;
			if let Some(e) = self.settle_first_of(a, total, need, held) {
				return Err(e);
			}
			return Err(self.short_of(a, need.saturating_sub(total).max(1), format!("the wallet's live coins of asset {} hold {} and the order \
				of {} and its fee need {} (refresh {}, offboard {}), with any change at least the operator's smallest leaf of {}: board or \
				receive more, or place less", a, total, ask.amount, need, refresh, offboard, min))?);
		};
		let bound = max_fee_ppm.unwrap_or(DEFAULT_MAX_FEE_PPM);
		if !fee_within(fee, ask.amount, bound) {
			return Err(Error::Refused(format!("placing the order costs {} of asset {}, above the wallet's bound of {} ppm of its amount {} \
				(raise it with max_fee_ppm)", fee, a, bound, ask.amount)));
		}
		let full_price = terms.price(ask.amount).unwrap_or(0);
		let q = json!({
			"sell": a.to_string(), "amount": ask.amount.to_string(), "want": b.to_string(), "rate_num": ask.rate_num.to_string(),
			"rate_den": ask.rate_den.to_string(), "min_lot": ask.min_lot.to_string(), "expiry_locktime": ask.expiry,
			"full_price": full_price.to_string(),
			"credits_to": match ask.maker_prog { Some(p) => json!(hex(&p)), None => json!("the order's own key") },
			"fee": {"asset": a.to_string(), "amount": fee.to_string(), "refresh": refresh.to_string(),
				"offboard": offboard_fee(&schedule, ask.amount).to_string(), "unlock_margin": margin.to_string()},
			"gives": chosen.iter().map(|c| c.row.leaf_id.clone()).collect::<Vec<_>>(),
			"change": change.to_string(),
		});
		Ok((q, Plan { coins: chosen, fee, margin, change }))
	}

	/// Refuses `p` as the program an order's credits are paid to when it is
	/// no key (a credit there could never be spent), the program of an Arca
	/// script the wallet holds or held (a leaf, a board, a coin received, an
	/// output a forfeit of it made), or the credit program of another of its
	/// orders.
	fn check_maker_prog(&self, p: &[u8; 32]) -> Result<(), Error> {
		if XOnlyPublicKey::from_slice(p).is_err() {
			return Err(Error::Refused(format!("the maker program {} is no key: a credit paid there could never be spent", hex(p))));
		}
		let coins = self.store.coins()?;
		let now = if coins.is_empty() { None } else { Some(self.now()?) };
		for c in coins {
			// Every script a pair of the coin's rebindable signatures spends:
			// its leaf, its board output for a coin resting on a board, and
			// the checkpoint it moves into when transferred. Resolve locally
			// against stored accepted bases (without querying chain finality)
			// so historical coins do not trigger O(N) unbatched header RPCs.
			let mut scripts = vec![];
			if let Ok(record) = Self::record_of(&c) {
				if let arca_covenant::CoinRecord::Board(ref b) = record {
					scripts.push(("board", b.output().script_pubkey));
				}
				let first = super::pay::first_expiry(&record).unwrap_or(u32::MAX);
				let policy = self.followed_policy(first, now.expect("non-empty coins sets now"));
				let resolved = self.accepted_bases(&record, &c.bases)
					.ok()
					.and_then(|txs| self.resolve(&record, &txs, &policy).ok())
					.or_else(|| self.held(&c).ok().map(|(_, a)| a.valid));
				if let Some(valid) = resolved {
					scripts.push(("leaf", valid.output().script_pubkey));
					scripts.push(("checkpoint", valid.checkpoint().script_pubkey()));
					scripts.push(("checkpoint", valid.checkpoint_of(true, valid.value).script_pubkey()));
				}
			}
			if let Some((what, _)) = scripts.iter().find(|(_, s)| v1_program(s) == Some(*p)) {
				return Err(Error::Refused(format!("the maker program {} is the {} script of the wallet's coin {}, an Arca script: a pair of \
					rebindable signatures over one credit there would spend every other credit of the same value; credits go to a plain \
					key (the order's own unless named)", hex(p), what, c.leaf_id)));
			}
			for f in self.store.forfeits_of(&c.leaf_id)? {
				let Ok(ff) = self.forfeit_of(&c, &f) else { continue };
				if v1_program(&ff.output().script_pubkey) == Some(*p) {
					return Err(Error::Refused(format!("the maker program {} is the script of a forfeit of the wallet's coin {}, an Arca \
						script: credits go to a plain key (the order's own unless named)", hex(p), c.leaf_id)));
				}
			}
		}
		for (id, terms, index, _, _, _) in self.store.orders()? {
			let t = Self::order_terms(&terms)?;
			if t.maker_prog == *p || self.keys.order_program(index)? == *p {
				return Err(Error::Refused(format!("the maker program {} is the credit program of the wallet's order {}: each order's \
					credits go to a key of their own", hex(p), id)));
			}
		}
		Ok(())
	}

	fn order_terms(stored: &str) -> Result<FillOrder, Error> {
		let v: Value = serde_json::from_str(stored).map_err(|e| Error::Store(e.to_string()))?;
		FillOrder::from_relay(&v).map(|(_, t)| t).map_err(|e| Error::Store(e.to_string()))
	}

	/// Places `ask` (see the [module documentation](self)). With `shown`, it
	/// goes ahead only on the fee and the coins the program showed (an
	/// [`Self::order_quote`]'s `fee` and `gives`). Answers the order, named
	/// by the participation that places it, and its terms; `sync` completes
	/// it, and [`Self::orders`] says where it rests.
	pub fn order_place(&mut self, ask: &OrderAsk, max_fee_ppm: Option<u64>, shown: Option<&Value>) -> Result<Value, Error> {
		self.witnessed_now()?;
		let info = self.server_info()?;
		let (quote, plan) = self.order_plan(&info, ask, max_fee_ppm)?;
		if let Some(s) = shown {
			for k in ["fee", "gives"] {
				if s[k] != quote[k] {
					return Err(Error::Refused(format!("the order's {} changed since it was shown: it is now {}", k, quote[k])));
				}
			}
		}
		let index = self.store.take_index(ORDERS)?;
		let key = self.keys.order(index)?;
		let terms = FillOrder { asset_a: ask.sell, asset_b: ask.want, rate_num: ask.rate_num, rate_den: ask.rate_den,
			maker_prog: match ask.maker_prog { Some(p) => p, None => self.keys.order_program(index)? }, min_lot: ask.min_lot,
			expiry_locktime: ask.expiry, maker_x: key.x_only_public_key().0.serialize() };
		let destination = terms.script_pubkey();
		let mut wanted = vec![Wanted::Offboard { asset: ask.sell, value: ask.amount, script: destination.clone() }];
		let mut wanted_json = vec![json!({"offboard": {"asset": ask.sell.to_string(), "value": ask.amount.to_string(),
			"script": hex(destination.as_bytes()), "margin": plan.margin.to_string()}})];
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
		let stored = terms.to_relay(&OutPoint::default()).to_string();
		self.store.atomically(|s| {
			s.put_participation(&pid, &body.to_string(), &serde_json::to_string(&given).expect("strings"), &Value::Array(wanted_json.clone()).to_string())?;
			for l in &given {
				s.set_coin_state(l, "given", &format!("order {}", pid))?;
			}
			s.put_order(&pid, &stored, index, ask.amount)
		})?;
		let answer = self.submit_participation_body(&pid, &body, &given)?;
		Ok(json!({"order": pid, "state": answer["state"], "terms": Self::terms_json(&terms), "amount": ask.amount.to_string(),
			"fee": quote["fee"], "gives": given, "change": plan.change.to_string(),
			"note": self.spelling.say("placed: once the operator's round pays the order's offboard and is final, {sync} hands over the \
				forfeits; the operator then unlocks it into the order's address, where it rests on the chain. {orders} says where, with its \
				terms as SeqDEX's relay serves them")}))
	}

	/// The terms an order rests under, without the outpoint (the relay's
	/// field names).
	fn terms_json(t: &FillOrder) -> Value {
		let mut v = t.to_relay(&OutPoint::default());
		if let Some(o) = v.as_object_mut() {
			o.remove("covenant_txid");
			o.remove("covenant_vout");
		}
		v
	}

	/// Moves each order the wallet placed on as far as `sync` takes it: once
	/// its participation is released, the offboard output it was paid to is
	/// recorded; once the wallet has held the preimage for
	/// [`UNLOCK_GRACE_SECONDS`] and the operator has not unlocked the output
	/// into the order's address, the wallet unlocks it itself, its margin
	/// paying the fee where the node accepts the asset.
	pub(crate) fn progress_orders(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		let now = self.now()?.to_consensus_u32();
		for (id, terms, _, amount, placed_at, unlock_after) in self.store.orders()? {
			match self.slice_item(&id) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let Some((_, _, _, _, state, preimage, _)) = self.store.participation(&id)? else { continue };
			let Some(at) = placed_at else {
				if state == "released" {
					let news: Value = serde_json::from_str(&self.store.participation_news(&id)?.unwrap_or_default())
						.map_err(|e| Error::Store(e.to_string()))?;
					let off = &news["offboards"][0];
					let (Some(round), Some(vout)) = (news["round"].as_str(), off["vout"].as_u64()) else { continue };
					let at = format!("{}:{}", round, vout);
					self.store.set_order_offboard(&id, &at, now.saturating_add(UNLOCK_GRACE_SECONDS))?;
					out.push(json!({"order": id, "state": "unlocking", "offboard": at}));
				}
				continue;
			};
			let off = parse_outpoint(&at)?;
			if !self.chain.unspent(&off)? || unlock_after.is_some_and(|t| now < t) {
				continue;
			}
			// The operator has not unlocked it: the wallet does, with the
			// preimage it holds.
			let Some(pre) = preimage.as_deref() else { continue };
			let t = Self::order_terms(&terms)?;
			match self.unlock_order(&id, &off, &t, amount, &unhex32(pre)?) {
				Ok(txid) => out.push(json!({"order": id, "unlocked": txid.to_string(),
					"note": "the operator had not unlocked the order's offboard: the wallet did, with the preimage it holds"})),
				Err(e) => out.push(json!({"order": id, "unlock": e.to_string()})),
			}
		}
		Ok(out)
	}

	/// The unlock of order `id`'s offboard output at `off` into the order's
	/// address, its margin the fee: where the node does not take the asset
	/// for fees the operator's watcher, which attaches a coin, unlocks it.
	fn unlock_order(&self, id: &str, off: &OutPoint, t: &FillOrder, amount: u64, preimage: &[u8; 32]) -> Result<Txid, Error> {
		let tx = self.chain.transaction(&off.txid)?.ok_or_else(|| Error::Node(format!("the node does not have round {}", off.txid)))?;
		let out = tx.output.get(off.vout as usize)
			.ok_or_else(|| Error::Refused(format!("order {}: round {} has no output {}", id, off.txid, off.vout)))?;
		let held = out.value.explicit()
			.ok_or_else(|| Error::Refused(format!("order {}: round {} has no explicit output {}", id, off.txid, off.vout)))?;
		let news: Value = serde_json::from_str(&self.store.participation_news(id)?.unwrap_or_default()).map_err(|e| Error::Store(e.to_string()))?;
		let units = news["offboards"][0]["reclaim_units"].as_u64().unwrap_or(0) as u16;
		let reclaim_delay = RelativeTime::from_units(units).map_err(|e| Error::Refused(e.to_string()))?;
		let unlock_hash = sha256::Hash::hash(preimage).to_byte_array();
		let new_policy = OffboardPolicy {
			unlock_hash,
			destination: ExplicitOutput::new(t.asset_a, amount, t.script_pubkey()), operator: self.operator,
			reclaim_delay,
		};
		let policy = if new_policy.script_pubkey() == out.script_pubkey {
			new_policy
		} else {
			let legacy_policy = OffboardPolicy {
				unlock_hash,
				destination: ExplicitOutput::new(t.asset_a, amount, t.legacy_script_pubkey()), operator: self.operator,
				reclaim_delay,
			};
			if legacy_policy.script_pubkey() == out.script_pubkey {
				legacy_policy
			} else {
				return Err(Error::Refused(format!("order {}: round {} output {} pays neither the current nor the pre-issuance-guard offboard script",
					id, off.txid, off.vout)));
			}
		};
		if self.chain.floor_per_kvb(t.asset_a)?.is_none() {
			return Err(Error::Refused(format!("the node does not take asset {} for fees now: the operator's watcher unlocks the order, \
				attaching a coin of its own", t.asset_a)));
		}
		let u = policy.unlock_tx(*off, held, preimage, &FeeSource::Reserve).map_err(|e| Error::Refused(e.to_string()))?;
		self.chain.broadcast(&u.tx)
	}

	/// What the chain says of order `id` (its offboard at `placed_at`), as of
	/// now: followed from the offboard's unlock through every fill, by the
	/// leaf each spend took (FILL or REFUND), never from a record.
	fn order_standing(&self, t: &FillOrder, amount: u64, placed_at: Option<&str>, state: &str) -> Result<Standing, Error> {
		let wait = |s: &'static str, note: &str| Standing { state: s, at: None, legacy: false, fills: vec![], note: Some(note.to_string()) };
		let Some(at) = placed_at else {
			return Ok(match state {
				"submitting" | "pending" => wait("waiting", "waiting for the operator's round"),
				"issued" | "forfeiting" => wait("in_round", "in the operator's round: sync hands over the forfeits once it is final"),
				"released" => wait("unlocking", "released: the offboard is unlocked into the order's address next"),
				s => wait("not_placed", &format!("its participation is {}: the order was not placed, and its coins are the wallet's", s)),
			});
		};
		let off = parse_outpoint(at)?;
		let from = self.chain.finality(&off.txid)?.height().unwrap_or(0).saturating_sub(1);
		let Some((unlock, _)) = self.chain.spender(&off, from)? else {
			return Ok(wait("unlocking", &format!("the round's offboard output {} is not unlocked yet", at)));
		};
		let i = unlock.input.iter().position(|x| x.previous_output == off).expect("it spends it");
		let made = unlock.output.get(i).and_then(ExplicitOutput::from_txout);
		let (order_spk, fill_leaf, legacy) = match made.as_ref() {
			Some(o) if o.asset == t.asset_a && o.value == amount && o.script_pubkey == t.script_pubkey() => {
				(t.script_pubkey(), t.fill_leaf(), false)
			},
			Some(o) if o.asset == t.asset_a && o.value == amount && o.script_pubkey == t.legacy_script_pubkey() => {
				(t.legacy_script_pubkey(), t.legacy_fill_leaf(), true)
			},
			_ => {
				return Ok(Standing { state: "spent", at: None, legacy: false, fills: vec![], note: Some(format!("the offboard output {} was spent by {}, which pays \
					no order of these terms at its output {}: reclaimed by the operator after its delay", at, unlock.txid(), i)) });
			},
		};
		let mut here = OutPoint::new(unlock.txid(), i as u32);
		let mut held = amount;
		let mut from = self.chain.finality(&unlock.txid())?.height().unwrap_or(from);
		let mut fills = vec![];
		loop {
			if self.chain.unspent(&here)? {
				let note = Some(format!("its transaction is {}", self.chain.finality(&here.txid)?.word()));
				return Ok(Standing { state: "resting", at: Some((here, held)), legacy, fills, note });
			}
			let Some((tx, h)) = self.chain.spender(&here, from)? else {
				return Ok(Standing { state: "spent", at: Some((here, held)), legacy, fills, note: Some("spent by a transaction the node no longer has".into()) });
			};
			let k = tx.input.iter().position(|x| x.previous_output == here).expect("it spends it");
			// The leaf it spent by: the script before the control block, an
			// annex (BIP341) set aside, which neither leaf covers.
			let w = arca_covenant::witness::without_annex(&tx.input[k].witness.script_witness);
			let leaf = if w.len() >= 2 { w[w.len() - 2].as_slice() } else { &[] };
			let finality = self.chain.finality(&tx.txid())?.word();
			if leaf == t.refund_leaf().as_bytes() {
				return Ok(Standing { state: "refunded", at: None, legacy, fills, note: Some(format!("refunded by {} ({})", tx.txid(), finality)) });
			}
			if leaf != fill_leaf.as_bytes() {
				return Ok(Standing { state: "spent", at: None, legacy, fills, note: Some(format!("spent by {} through neither FILL nor REFUND", tx.txid())) });
			}
			let credit = tx.output.get(2 * k).and_then(|o| o.value.explicit()).unwrap_or(0);
			let rest = tx.output.get(2 * k + 1).and_then(ExplicitOutput::from_txout)
				.filter(|o| o.asset == t.asset_a && o.script_pubkey == order_spk).map(|o| o.value);
			let remainder = rest.unwrap_or(0);
			fills.push(json!({"txid": tx.txid().to_string(), "k": k, "filled": (held - remainder.min(held)).to_string(),
				"credit_vout": 2 * k, "credited": credit.to_string(), "remainder": remainder.to_string(),
				"remainder_vout": rest.map(|_| 2 * k + 1), "finality": finality}));
			match rest {
				Some(v) => {
					here = OutPoint::new(tx.txid(), (2 * k + 1) as u32);
					held = v;
					from = h.unwrap_or(from);
				},
				None => return Ok(Standing { state: "filled", at: None, legacy, fills, note: None }),
			}
		}
	}

	/// The order resting at `at` holding `held`, as an offer on SeqDEX's
	/// relay, unsigned: what `seqob-relaycli post` signs with the maker's own
	/// relay key and posts. Its amounts are what the order holds there and
	/// its full price; it lasts until the earlier of six days from now and
	/// the operator's order margin before the REFUND opens. `None` when its
	/// full price is no whole number of atoms, which the relay does not list,
	/// or when it would expire within a minute.
	fn relay_offer(id: &str, t: &FillOrder, at: &OutPoint, held: u64, margin_s: u64) -> Option<Value> {
		let want = held as u128 * t.rate_num as u128;
		if want % t.rate_den as u128 != 0 {
			return None;
		}
		let now = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
		let expires = (now + RELAY_OFFER_SECONDS).min((t.expiry_locktime as u64).saturating_sub(margin_s));
		if expires < now + 60 {
			return None;
		}
		Some(json!({
			"offer_id": format!("arca-{}", &id[..id.len().min(16)]), "schema_version": 1,
			"pair": {"base_asset": t.asset_a.to_string(), "quote_asset": t.asset_b.to_string()},
			"trade_dir": "TRADE_DIR_SELL",
			"base_amount": held.to_string(), "offer_amount": held.to_string(), "offer_asset": t.asset_a.to_string(),
			"want_amount": ((want / t.rate_den as u128) as u64).to_string(), "want_asset": t.asset_b.to_string(),
			"allow_partial": true, "min_fill": t.min_lot.to_string(),
			"created_at_unix": now.to_string(), "expires_at_unix": expires.to_string(),
			"covenant": t.to_relay(at),
		}))
	}

	/// The chain's median time `seconds` from now: an order's expiry named
	/// as a delay.
	pub fn expiry_in(&self, seconds: u32) -> Result<u32, Error> {
		Ok(self.now()?.to_consensus_u32().saturating_add(seconds))
	}

	/// Every order the wallet placed, as the chain shows it now: its state
	/// (`waiting` for its round, `in_round`, `unlocking`, `resting`, `filled`,
	/// `refunded`, or `not_placed`), where it rests and what it holds there
	/// with its terms as SeqDEX's relay serves them (`relay`) and as an offer
	/// for it to post (`offer`, unsigned), each fill with
	/// what it credited, the credits unspent at its credit program, and
	/// when its REFUND opens. Asks the node only.
	pub fn orders(&self) -> Result<Value, Error> {
		let mut out = vec![];
		for (id, terms, index, amount, placed_at, _) in self.store.orders()? {
			let t = Self::order_terms(&terms)?;
			let state = self.store.participation_state(&id)?.unwrap_or_default();
			let s = self.order_standing(&t, amount, placed_at.as_deref(), &state)?;
			let own = t.maker_prog == self.keys.order_program(index)?;
			let credits: Vec<Value> = self.chain.coins_at(&[t.maker_script_pubkey()])?.into_iter()
				.map(|(op, o, h)| json!({"outpoint": outpoint_text(&op), "asset": o.asset.explicit().map(|a| a.to_string()),
					"value": o.value.explicit().map(|v| v.to_string()), "height": h})).collect();
			let mut v = json!({"order": id, "state": s.state, "amount": amount.to_string(), "terms": Self::terms_json(&t),
				"fills": s.fills, "credits": credits, "credits_to": if own { "the order's own key: board spends them" } else {
					"the program named when it was placed" },
				"refund_from": t.expiry_locktime});
			if let Some((at, held)) = s.at {
				v["rests_at"] = json!(outpoint_text(&at));
				v["holds"] = json!(held.to_string());
				if s.state == "resting" {
					v["final"] = json!(self.chain.finality(&at.txid)?.is_final());
					if s.legacy {
						v["legacy"] = json!(true);
						v["offer"] = json!({"note": "placed under the pre-issuance-guard FILL script: not listed on SeqDEX's relay (still fillable on chain by anyone with its terms until spent; refund once its REFUND opens)"});
					} else {
						v["relay"] = t.to_relay(&at);
						v["offer"] = match Self::relay_offer(&id, &t, &at, held, ORDER_MARGIN_SECONDS) {
							Some(o) => o,
							None => json!({"note": "not listable on SeqDEX's relay as it rests: its full price is no whole number of atoms, \
								or its REFUND opens within the operator's order margin"}),
						};
					}
				}
			}
			if let Some(n) = s.note {
				v["note"] = json!(n);
			}
			out.push(v);
		}
		Ok(Value::Array(out))
	}

	/// Takes back what order `id` holds where it rests, by its REFUND, once
	/// the chain's median time has passed its `expiry_locktime`: to a new
	/// address of the wallet's, the fee from the order's own value where the
	/// node takes its asset for fees, else from an on-chain coin of the
	/// wallet's in `fee_asset` (or one the node takes).
	pub fn order_refund(&mut self, id: &str, fee_asset: Option<AssetId>) -> Result<Value, Error> {
		let (_, terms, index, amount, placed_at, _) = self.store.orders()?.into_iter().find(|o| o.0 == id)
			.ok_or_else(|| Error::Refused(format!("the wallet placed no order {}", id)))?;
		let t = Self::order_terms(&terms)?;
		let state = self.store.participation_state(&id)?.unwrap_or_default();
		let s = self.order_standing(&t, amount, placed_at.as_deref(), &state)?;
		let (Some((at, held)), "resting") = (s.at, s.state) else {
			return Err(Error::Refused(format!("order {} is {}: only an order resting on the chain is refunded", id, s.state)));
		};
		let now = self.now()?.to_consensus_u32();
		if now <= t.expiry_locktime {
			return Err(Error::Refused(format!("order {}'s REFUND opens once the chain's median time passes {}, and it is {}: until then the \
				order rests, and anyone may fill it", id, t.expiry_locktime, now)));
		}
		let to = self.new_script(RECEIVE)?;
		let key = self.keys.order(index)?;
		let tx = match self.chain.floor_per_kvb(t.asset_a)? {
			Some(_) if fee_asset.is_none_or(|a| a == t.asset_a) => {
				let mut fee = self.fee_for(t.asset_a, 250)?;
				loop {
					let out = [ExplicitOutput::new(t.asset_a, held - fee.min(held), to.clone())];
					let ks = if s.legacy {
						t.legacy_refund_tx(at, held, &out, &FeeSource::Reserve)
					} else {
						t.refund_tx(at, held, &out, &FeeSource::Reserve)
					}.map_err(|e| Error::Refused(e.to_string()))?;
					let needed = self.fee_for(t.asset_a, Self::signed_vsize_with(&ks.tx, &[], &[0]))?;
					if needed > fee {
						fee = needed;
						continue;
					}
					let sg = arca_covenant::sign::sign_digest(&key, &ks.sighash(self.genesis.genesis_hash()).map_err(|e| Error::Refused(e.to_string()))?,
						&random32());
					break ks.finish(vec![sg.as_ref().to_vec()]).tx;
				}
			},
			_ => self.refund_with_coin(&t, s.legacy, at, held, &to, &key, fee_asset)?,
		};
		let txid = self.chain.broadcast(&tx)?;
		let value = tx.output.iter().find(|o| o.script_pubkey == to).and_then(|o| o.value.explicit()).unwrap_or(0);
		Ok(json!({"order": id, "refund": txid.to_string(), "asset": t.asset_a.to_string(), "value": value.to_string(),
			"address": self.chain.address(&to)?, "from": outpoint_text(&at)}))
	}

	/// The REFUND of the order at `at` with a fee coin of the wallet's: the
	/// whole of what the order holds to `to`, the fee from the coin.
	fn refund_with_coin(&self, t: &FillOrder, legacy: bool, at: OutPoint, held: u64, to: &Script, key: &elements::secp256k1_zkp::Keypair,
		fee_asset: Option<AssetId>) -> Result<Transaction, Error>
	{
		let holdings = self.fee_holdings()?;
		let asset = match fee_asset {
			Some(a) => a,
			None => self.choose_fee_asset(t.asset_a, &holdings)?,
		};
		let (op, coin, ckey) = self.fee_candidates()?.into_iter().filter(|(_, o, _)| o.asset.explicit() == Some(asset))
			.max_by_key(|(_, o, _)| o.value.explicit().unwrap_or(0))
			.ok_or_else(|| Error::Refused(format!("the wallet holds no on-chain coin of asset {} to pay the REFUND's fee with", asset)))?;
		let change = self.new_script(super::keys::CHANGE)?;
		let mut fee = self.fee_for(asset, 400)?;
		loop {
			let src = FeeSource::Coin { outpoint: op, coin: coin.clone(), fee, change: change.clone() };
			let out = [ExplicitOutput::new(t.asset_a, held, to.clone())];
			let ks = if legacy {
				t.legacy_refund_tx(at, held, &out, &src)
			} else {
				t.refund_tx(at, held, &out, &src)
			}.map_err(|e| Error::Refused(e.to_string()))?;
			let needed = self.fee_for(asset, Self::signed_vsize_with(&ks.tx, &[1], &[0]))?;
			if needed > fee {
				fee = needed;
				continue;
			}
			let sg = arca_covenant::sign::sign_digest(key, &ks.sighash(self.genesis.genesis_hash()).map_err(|e| Error::Refused(e.to_string()))?,
				&random32());
			let mut tx = ks.finish(vec![sg.as_ref().to_vec()]).tx;
			self.sign_p2wpkh(&mut tx, 1, &coin, &ckey);
			return Ok(tx);
		}
	}
}

/// Reads an order's terms from the command line or a program: `{sell,
/// amount, want, rate_num, rate_den, min_lot?, expiry, maker_prog?}`.
pub fn ask_of(a: &Value) -> Result<OrderAsk, Error> {
	let asset = |k: &str| -> Result<AssetId, Error> {
		AssetId::from_str(a[k].as_str().unwrap_or("")).map_err(|e| Error::Parse(format!("{}: {}", k, e)))
	};
	// A number, or a decimal string as 64-bit integers are written in JSON.
	let n = |k: &str| -> Result<u64, Error> {
		match &a[k] {
			Value::Number(x) => x.as_u64().ok_or_else(|| Error::Parse(format!("{}: {}", k, x))),
			Value::Null => Err(Error::Parse(format!("{} is missing", k))),
			v => amount(v, k),
		}
	};
	let amount_v = n("amount")?;
	let maker_prog = match a["maker_prog"].as_str().filter(|s| !s.is_empty()) {
		Some(h) => Some(unhex(h)?.try_into().map_err(|_| Error::Parse("maker_prog: 32 bytes of hex".into()))?),
		None => None,
	};
	Ok(OrderAsk {
		sell: asset("sell")?, amount: amount_v, want: asset("want")?, rate_num: n("rate_num")?, rate_den: n("rate_den")?,
		min_lot: if a["min_lot"].is_null() { amount_v } else { n("min_lot")? },
		expiry: u32::try_from(n("expiry")?).map_err(|_| Error::Parse("expiry: above 2^32".into()))?,
		maker_prog,
	})
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn an_ask_is_read_as_the_command_line_writes_it() {
		let a = AssetId::from_slice(&[1; 32]).unwrap();
		let b = AssetId::from_slice(&[2; 32]).unwrap();
		let v = json!({"sell": a.to_string(), "amount": "1000000", "want": b.to_string(), "rate_num": 3, "rate_den": "2",
			"expiry": 1_900_000_000u64});
		let ask = ask_of(&v).unwrap();
		assert_eq!((ask.amount, ask.rate_num, ask.rate_den, ask.min_lot, ask.expiry), (1_000_000, 3, 2, 1_000_000, 1_900_000_000));
		assert_eq!(ask.maker_prog, None);
		let mut w = v.clone();
		w["maker_prog"] = json!("11".repeat(32));
		assert_eq!(ask_of(&w).unwrap().maker_prog, Some([0x11; 32]));
		w["maker_prog"] = json!("11");
		assert!(ask_of(&w).is_err());
		w["expiry"] = json!(1u64 << 33);
		assert!(ask_of(&w).is_err());
	}

	#[test]
	fn the_relay_offer_sells_what_rests_at_its_full_price() {
		let a = AssetId::from_slice(&[1; 32]).unwrap();
		let b = AssetId::from_slice(&[2; 32]).unwrap();
		let now = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs() as u32;
		let t = FillOrder { asset_a: a, asset_b: b, rate_num: 3, rate_den: 2, maker_prog: [3; 32], min_lot: 100_000,
			expiry_locktime: now + 48 * 3600, maker_x: [4; 32] };
		let at = OutPoint::new(Txid::from_str(&"ab".repeat(32)).unwrap(), 1);
		let o = Wallet::relay_offer(&"cd".repeat(32), &t, &at, 600_000, 21_600).unwrap();
		assert_eq!((o["offer_amount"].as_str(), o["want_amount"].as_str(), o["base_amount"].as_str()), (Some("600000"), Some("900000"),
			Some("600000")));
		assert_eq!((o["trade_dir"].as_str(), o["offer_asset"].as_str(), o["want_asset"].as_str()), (Some("TRADE_DIR_SELL"),
			Some(a.to_string().as_str()), Some(b.to_string().as_str())));
		assert_eq!(o["covenant"], t.to_relay(&at));
		assert_eq!(o["offer_id"], json!(format!("arca-{}", "cd".repeat(8))));
		// It ends six hours before the REFUND, inside the relay's seven days.
		assert_eq!(o["expires_at_unix"], json!((now as u64 + 42 * 3600).to_string()));
		// No whole price, or a REFUND inside the margin: not listable.
		assert!(Wallet::relay_offer("x", &t, &at, 600_001, 21_600).is_none());
		let soon = FillOrder { expiry_locktime: now + 3600, ..t.clone() };
		assert!(Wallet::relay_offer("x", &soon, &at, 600_000, 21_600).is_none());
	}

	#[test]
	fn a_v1_program_is_read_from_its_script() {
		let p = [7u8; 32];
		let s = elements::script::Builder::new().push_int(1).push_slice(&p).into_script();
		assert_eq!(v1_program(&s), Some(p));
		let v0 = elements::script::Builder::new().push_int(0).push_slice(&p).into_script();
		assert_eq!(v1_program(&v0), None);
		assert_eq!(parse_outpoint(&format!("{}:3", "ab".repeat(32))).unwrap().vout, 3);
		assert!(parse_outpoint("nope").is_err());
	}

	#[test]
	fn fill_leaf_guards_issuance_and_legacy_refund_stays_spendable() {
		let mut a = [0u8; 32];
		let mut b = [0u8; 32];
		for i in 0..32 {
			a[i] = i as u8;
			b[i] = 32 + i as u8;
		}
		let o = FillOrder {
			asset_a: AssetId::from_byte_array(a),
			asset_b: AssetId::from_byte_array(b),
			rate_num: 3,
			rate_den: 7,
			maker_prog: [0x11; 32],
			min_lot: 500_000_000,
			expiry_locktime: 400,
			maker_x: [0x22; 32],
		};
		let leaf = o.fill_leaf();
		assert!(leaf.as_bytes().starts_with(&[0xcd, 0xcc, 0x00, 0x88]), "FILL leaf must start with issuance guard");
		assert_eq!(hex(o.script_pubkey().as_bytes()), "5120e2efa7e374b19b18b9ec28957013aa2dd746e581e2ba83e850607e0f8f45f15d");
		assert_eq!(hex(o.legacy_script_pubkey().as_bytes()), "5120b22544534c99090050a06eece12231a2321f4144661ab3964408d5780821afaa");
		assert_eq!(o.legacy_fill_leaf().as_bytes(), &leaf.as_bytes()[4..]);

		// FillOrder::check refuses both new issuance and reissuance on the covenant input.
		let plan = o.plan(1_000_000_000, 1_000_000_000).unwrap();
		let mut tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn::default()],
			output: vec![plan.credit.txout()],
		};
		assert!(o.check(&tx, 0, 1_000_000_000).is_ok());

		tx.input[0].asset_issuance = elements::AssetIssuance {
			asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
			asset_entropy: [0x42; 32],
			amount: elements::confidential::Value::Explicit(100),
			inflation_keys: elements::confidential::Value::Null,
			..Default::default()
		};
		assert!(o.check(&tx, 0, 1_000_000_000).is_err(), "new issuance must be refused");

		tx.input[0].asset_issuance.asset_blinding_nonce = elements::secp256k1_zkp::Tweak::from_slice(&[0x77; 32]).unwrap();
		assert!(o.check(&tx, 0, 1_000_000_000).is_err(), "reissuance must be refused");

		// Legacy refund spends legacy_script_pubkey with legacy control block
		// (sibling = GOLD_LEGACY_FILL_HASH) for both reserve and fee-coin paths.
		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let maker_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[0x22; 32]).unwrap();
		let mut o_signed = o.clone();
		o_signed.maker_x = maker_kp.x_only_public_key().0.serialize();
		let genesis = elements::BlockHash::all_zeros();
		let at = OutPoint::new(Txid::from_str(&"11".repeat(32)).unwrap(), 0);
		let dest = elements::script::Builder::new().push_int(1).push_slice(&[0x33; 32]).into_script();
		let ks_new = o_signed.refund_tx(at, 1_000_000_000, &[ExplicitOutput::new(o_signed.asset_a, 999_995_000, dest.clone())], &FeeSource::Reserve).unwrap();
		let ks_leg = o_signed.legacy_refund_tx(at, 1_000_000_000, &[ExplicitOutput::new(o_signed.asset_a, 999_995_000, dest.clone())], &FeeSource::Reserve).unwrap();
		assert_ne!(ks_new.prevouts[0].script_pubkey, ks_leg.prevouts[0].script_pubkey);
		assert_eq!(ks_leg.prevouts[0].script_pubkey, o_signed.legacy_script_pubkey());
		assert_eq!(ks_new.prevouts[0].script_pubkey, o_signed.script_pubkey());
		let sg = arca_covenant::sign::sign_digest(&maker_kp, &ks_leg.sighash(genesis).unwrap(), &[0u8; 32]);
		let finished = ks_leg.finish(vec![sg.as_ref().to_vec()]);
		let w = &finished.tx.input[0].witness.script_witness;
		assert_eq!(w.len(), 3, "signed legacy REFUND witness is [sig, refund_leaf, control_block]");
		assert_eq!(w[1], o_signed.refund_leaf().to_bytes());
		let expected_cb = o_signed.legacy_output().control_block(&o_signed.refund_leaf()).unwrap();
		assert_eq!(w[2], expected_cb);
		let legacy_fill_hash = arca_covenant::taptree::leaf_hash(&o_signed.legacy_fill_leaf()).to_byte_array();
		assert_eq!(&w[2][33..65], &legacy_fill_hash, "control block commits legacy FILL sibling hash");
		// Fee-coin path also uses legacy_script_pubkey and legacy control block.
		let fee_coin = elements::TxOut {
			asset: elements::confidential::Asset::Explicit(o_signed.asset_b),
			value: elements::confidential::Value::Explicit(50_000),
			nonce: elements::confidential::Nonce::Null,
			script_pubkey: dest.clone(),
			witness: Default::default(),
		};
		let fee_src = FeeSource::Coin {
			outpoint: OutPoint::new(Txid::from_str(&"22".repeat(32)).unwrap(), 1),
			coin: fee_coin,
			fee: 2_000,
			change: dest.clone(),
		};
		let ks_coin = o_signed.legacy_refund_tx(at, 1_000_000_000, &[ExplicitOutput::new(o_signed.asset_a, 1_000_000_000, dest)], &fee_src).unwrap();
		assert_eq!(ks_coin.prevouts[0].script_pubkey, o_signed.legacy_script_pubkey());
		let sg_coin = arca_covenant::sign::sign_digest(&maker_kp, &ks_coin.sighash(genesis).unwrap(), &[1u8; 32]);
		let fin_coin = ks_coin.finish(vec![sg_coin.as_ref().to_vec()]);
		assert_eq!(fin_coin.tx.input[0].witness.script_witness[2], expected_cb);

		// Take::legacy_id differs from Take::id and commits legacy_script_pubkey.
		let take = arca_covenant::Take {
			order: at,
			terms: o.clone(),
			locked: 1_000_000_000,
			filled: 500_000_000,
			inputs: vec![LeafId([1; 32])],
			leaf: arca_covenant::TakeLeaf {
				asset: o.asset_a,
				value: 500_000_000,
				template: arca_covenant::Template::Vtxo1,
				owner: maker_kp.x_only_public_key().0,
				owner_nonce: [2; 32],
				exit_delay: RelativeTime::from_units(10).unwrap(),
			},
			fee: (o.asset_b, 500),
			not_before: None,
		};
		let chain = arca_covenant::Chain::new(genesis);
		let op_key = maker_kp.x_only_public_key().0;
		assert_ne!(take.id(&chain, &op_key), take.legacy_id(&chain, &op_key));

		// FillOrder::legacy_check accepts a partial fill resting at legacy_script_pubkey
		// while FillOrder::check refuses it.
		let part_credit = ExplicitOutput::new(o.asset_b, o.price(500_000_000).unwrap(), o.maker_script_pubkey());
		let leg_rest = ExplicitOutput::new(o.asset_a, 500_000_000, o.legacy_script_pubkey());
		let leg_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn::default()],
			output: vec![part_credit.txout(), leg_rest.txout()],
		};
		assert!(o.check(&leg_tx, 0, 1_000_000_000).is_err(), "guarded check must refuse legacy remainder");
		assert_eq!(o.legacy_check(&leg_tx, 0, 1_000_000_000).unwrap().remainder, 500_000_000);
	}
}
