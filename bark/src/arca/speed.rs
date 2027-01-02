//! Speeding up the wallet's transactions on the chain, and refreshing what
//! it receives out of round.
//!
//! **Speeding up.** A transaction the wallet needs (a step of an exit, its
//! claim, a coin coming home) can wait in the mempool for good: its fee was
//! set at the node's floor when it was broadcast, and the producers now take
//! only more, or the fee asset's price fell since. An exit's steps cannot be
//! replaced (their inputs signal no replacement, and an operator, a
//! watchtower or the wallet may each have broadcast them), so the wallet
//! speeds one up by a child: a transaction that spends an output of the
//! wallet's in the waiting transaction, or in one of its descendants, and
//! pays enough for itself and every ancestor still in the mempool, which the
//! producer adds by value in the reference unit whatever asset each pays in.
//! The child pays its fee in the asset of the output it spends when the node
//! accepts that asset for fees, and otherwise (or when that output is too
//! small) adds a coin of the wallet's on the chain in an accepted asset as a
//! second input. Its inputs signal replacement, so a later raise replaces it
//! instead of piling up children.
//!
//! An exit's steps leave the wallet that output: a step paid from its own
//! reserve pays the node's floor of it and gives the rest to the wallet's
//! change ([`super::exit::Payer::anchor`]). A coin of a supervised asset at an
//! address its issuer froze cannot be spent, so it speeds nothing up; the
//! wallet says so and looks for another output. A transaction in which
//! nothing is the wallet's (every step broadcast by someone else, from the
//! batch down to the leaf) cannot be sped up by the wallet at all, and the
//! refusal says that.
//!
//! [`Wallet::speed_up_exit`] runs at every `sync` for every exit under way:
//! a transaction it needs that has waited [`STUCK_BLOCKS`] blocks in the
//! mempool is sped up to twice the node's relay floor, and the rate doubles
//! at each further wait, at most [`MAX_RAISES`] times.
//!
//! **Refreshing what it receives.** A coin received out of round can be spent
//! twice by a sender up its lineage together with the operator, or taken by
//! a sender's exit of an earlier coin of its lineage, until it is refreshed
//! in a round. [`Wallet::refresh_received`] gives every such coin up in the
//! next round for a leaf of its own, at the operator's refresh fee, which
//! shortens that trust to one round's interval.

use std::str::FromStr;

use elements::secp256k1_zkp::Keypair;
use elements::{AssetId, OutPoint, Script, Sequence, Transaction, TxIn, TxOut, Txid};
use serde_json::{json, Value};

use arca_covenant::CoinRecord;

use super::chain::MempoolEntry;
use super::keys::{p2wpkh, CHANGE, RECEIVE};
use super::wallet::{owner_of, CoinDates, Wallet};
use super::Error;

/// Seconds a refresh of received coins may wait at the operator, for funds
/// or for its in-flight cap, before the wallet takes it back.
pub const WITHDRAW_AFTER: u64 = 120;
/// Seconds after taking a coin back from a refresh that waited before the
/// wallet gives it up in a refresh again.
pub const RETRY_AFTER: u64 = 600;

/// Seconds the person leaves the wallet alone before what it received
/// out of round is refreshed when no other rule asks for it
/// ([`Wallet::refresh_needed`]).
pub const REFRESH_IDLE: u64 = 120;
/// The rules [`Wallet::refresh_needed`] weighs, by name, in its order.
pub const REFRESH_RULES: [&str; 6] = ["arriving", "depth", "exposure", "expiry", "idle", "shape"];

/// The received coins [`Wallet::refresh_needed`] gives up for `reasons`
/// (the rules that hold, each with the coins it names), before any is kept
/// back, sorted and each once. While the wallet sets an instant limit
/// (`limit`), the coins each rule names and no other, and every received
/// coin (`received`) only for `idle`: a counted coin or trade proceeds no
/// rule names stay spendable. Without one, every received coin with any
/// rule but `shape`, whose coins go apart.
pub(crate) fn give_up_of(reasons: &[Value], received: &[String], limit: bool) -> Vec<String> {
	let others: Vec<&Value> = reasons.iter().filter(|r| r["rule"] != "shape").collect();
	let named = |r: &Value| r["coins"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(String::from)).collect::<Vec<_>>();
	let mut give: Vec<String> = if others.is_empty() {
		vec![]
	} else if limit {
		others.iter().flat_map(|r| if r["rule"] == "idle" { received.to_vec() } else { named(r) }).collect()
	} else {
		received.to_vec()
	};
	give.sort();
	give.dedup();
	give
}

/// [`Wallet::refresh_needed`]'s `exposure` rule when the node does not price
/// `unpriced` (asset ids), `bond` among them when it is the bond's own asset
/// (named apart, `bond_asset`): what cannot be valued is refreshed, every
/// received coin (`coins`, by leaf id), since none can be weighed.
fn unpriced_reason(unpriced: Vec<String>, bond: Option<String>, coins: Vec<String>) -> Value {
	let why = match &bond {
		Some(b) => {
			let others: Vec<&str> = unpriced.iter().map(String::as_str).filter(|a| *a != b.as_str()).collect();
			format!("the wallet's node has no rate for the bond's asset {}{}: the bond cannot be weighed against what the wallet holds \
				out of round, so what it holds out of round is refreshed", b,
				if others.is_empty() { String::new() } else { format!(", nor for {}", others.join(", ")) })
		},
		None => format!("the wallet's node does not price {}: what it holds out of round cannot be weighed against what it may hold, \
			so it is refreshed", unpriced.join(", ")),
	};
	let mut r = json!({"rule": "exposure", "unpriced": unpriced, "coins": coins, "why": why});
	if let Some(b) = bond {
		r["bond_asset"] = json!(b);
	}
	r
}

/// The wall-clock time, in seconds.
fn wall_now() -> u64 {
	web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The store's key for the time a refresh of received coins was given up.
fn received_key(pid: &str) -> String {
	format!("refresh-received:{}", pid)
}

/// The store's key for the time a received coin was taken back from a
/// refresh that waited.
fn withdrawn_key(leaf_id: &str) -> String {
	format!("refresh-withdrawn:{}", leaf_id)
}

/// What the operator can fund now of the asset named `asset` for refreshes,
/// by its `info`: what a round can pay of it (`fundable`), within what its
/// in-flight cap leaves (`in_flight_cap` less `in_flight`), when it sets
/// one. `None` when the operator does not say what it can fund, or does not
/// serve the asset.
fn fundable_room(info: &Value, asset: &str) -> Option<u64> {
	let a = info["assets"].as_array()?.iter().find(|a| a["asset"].as_str() == Some(asset))?;
	let n = |k: &str| a[k].as_str().and_then(|v| v.parse::<u64>().ok());
	let fundable = n("fundable")?;
	Some(match n("in_flight_cap") {
		Some(cap) => fundable.min(cap.saturating_sub(n("in_flight").unwrap_or(0))),
		None => fundable,
	})
}

/// Blocks a transaction an exit needs waits in the mempool before the wallet
/// speeds it up, and again between two raises.
pub(crate) const STUCK_BLOCKS: u64 = 2;
/// Times the wallet raises the rate of one exit, doubling it each time.
pub(crate) const MAX_RAISES: u64 = 8;
/// The keys of an exit's record that keep its speeding up across runs: the
/// height each of its transactions was first seen in the mempool at, how
/// often it was raised, and the height of the last raise.
pub(crate) const SEEN: &str = "seen";
pub(crate) const RAISES: &str = "raises";
pub(crate) const RAISED_AT: &str = "raised_at";
/// Every transaction the exit broadcast, across its runs.
pub(crate) const STEPS: &str = "steps";
/// A child's inputs signal replacement (BIP125): a raise replaces it.
const REPLACEABLE: Sequence = Sequence(0xffff_fffd);
/// How far the on-chain key windows are searched past the last index used.
const KEY_GAP: u32 = 20;

/// An output of the wallet's in a waiting transaction, which a child spends.
struct Handle {
	outpoint: OutPoint,
	out: TxOut,
	key: Keypair,
	/// The transaction holding it, as the mempool ranks it.
	entry: MempoolEntry,
	/// A child of the wallet's that spends it already, which a raise
	/// replaces.
	earlier: Option<Transaction>,
}

fn value_of(o: &TxOut) -> Option<(AssetId, u64)> {
	Some((o.asset.explicit()?, o.value.explicit()?))
}

impl Wallet {
	/// The wallet's on-chain key whose P2WPKH script is `script`.
	fn onchain_key_of(&self, script: &Script) -> Result<Option<Keypair>, Error> {
		if !script.is_v0_p2wpkh() {
			return Ok(None);
		}
		for chain in [RECEIVE, CHANGE] {
			for i in 0..self.store.indices(chain)?.saturating_add(KEY_GAP) {
				let k = self.keys.onchain(chain, i)?;
				if p2wpkh(&k) == *script {
					return Ok(Some(k));
				}
			}
		}
		Ok(None)
	}

	/// Whether `tx` is a child of the wallet's: every input signals
	/// replacement and spends an output of the wallet's.
	fn is_own_child(&self, tx: &Transaction) -> Result<bool, Error> {
		if tx.input.is_empty() || tx.input.iter().any(|i| i.sequence != REPLACEABLE) {
			return Ok(false);
		}
		for i in &tx.input {
			let Some(prev) = self.chain.transaction(&i.previous_output.txid)? else { return Ok(false) };
			let Some(o) = prev.output.get(i.previous_output.vout as usize) else { return Ok(false) };
			if self.onchain_key_of(&o.script_pubkey)?.is_none() {
				return Ok(false);
			}
		}
		Ok(true)
	}

	/// The output a child of `txid` spends: one of the wallet's, unspent but
	/// for a child of its own, in `txid` or in one of its descendants in the
	/// mempool, the deepest first, so that the child lifts the most
	/// ancestors. A refusal saying why there is none.
	fn handles(&self, txid: Txid) -> Result<Vec<Handle>, Error> {
		let mempool = self.chain.mempool_txs()?;
		let mut candidates = vec![];
		for t in std::iter::once(txid).chain(self.chain.mempool_descendants(&txid)?) {
			let Some(tx) = mempool.iter().find(|m| m.txid() == t).cloned() else { continue };
			if t != txid && self.is_own_child(&tx)? {
				continue;
			}
			let Some(entry) = self.chain.mempool_entry(&t)? else { continue };
			candidates.push((tx, entry));
		}
		candidates.sort_by(|a, b| b.1.ancestor_vsize.cmp(&a.1.ancestor_vsize));
		let supervised = self.chain.supervised_assets()?;
		let mut frozen = None;
		let mut found = vec![];
		for (tx, entry) in candidates {
			for (j, o) in tx.output.iter().enumerate() {
				let Some((asset, _)) = value_of(o) else { continue };
				if o.is_fee() {
					continue;
				}
				let Some(key) = self.onchain_key_of(&o.script_pubkey)? else { continue };
				if supervised.contains(&asset) {
					let (f, paused) = self.chain.freeze_status(asset, &o.script_pubkey)?;
					if f || paused {
						frozen = Some(asset);
						continue;
					}
				}
				let outpoint = OutPoint::new(tx.txid(), j as u32);
				let spender = mempool.iter().find(|m| m.input.iter().any(|i| i.previous_output == outpoint)).cloned();
				let earlier = match spender {
					None => None,
					Some(s) if self.is_own_child(&s)? => Some(s),
					Some(_) => continue,
				};
				found.push(Handle { outpoint, out: o.clone(), key, entry, earlier });
			}
		}
		if !found.is_empty() {
			return Ok(found);
		}
		Err(Error::Refused(match frozen {
			Some(a) => format!("{} cannot be sped up: the only output of the wallet's in it is of asset {}, which its issuer froze at that \
				address, so it cannot be spent", txid, a),
			None => format!("{} cannot be sped up by this wallet: nothing in it or in what spends it in the mempool is the wallet's to \
				spend", txid),
		}))
	}

	/// Speeds up `txid`, which waits in the mempool: a child spending an
	/// output of the wallet's in it or in a descendant pays for itself and
	/// every ancestor still in the mempool at `rate` atoms of the reference
	/// unit per 1,000 vbytes (by default twice the node's relay floor), in
	/// `fee_asset` or, unnamed, in the asset of that output where the node
	/// accepts it and otherwise in one the wallet chooses among those it
	/// holds on the chain. A child of the wallet's already spending that
	/// output is replaced, outbid as the node asks. Refused above `max_fee`
	/// atoms of the fee asset, when given.
	pub fn speed_up(&mut self, txid: Txid, fee_asset: Option<AssetId>, rate: Option<u64>, max_fee: Option<u64>) -> Result<Value, Error> {
		let (in_block, in_mempool) = self.chain.whereabouts(&txid)?;
		if in_block {
			return Err(Error::Refused(format!("{} is in a block already: it needs no speeding up", txid)));
		}
		if !in_mempool {
			return Err(Error::Refused(format!("{} is not in the node's mempool: it cannot be sped up until it is broadcast again", txid)));
		}
		let floor = self.chain.relay_floor_value()?;
		let rate = rate.unwrap_or(floor.saturating_mul(2)).max(floor);
		let mut all = self.handles(txid)?.into_iter();
		let h = all.next().expect("one at least");
		// The package's other outputs of the wallet's, which pay before a coin
		// of the wallet's on the chain is added.
		let mut more: Vec<Handle> = all.filter(|o| o.earlier.is_none()).collect();
		let (h_asset, h_value) = value_of(&h.out).expect("an explicit output");
		let rates = self.chain.fee_rates()?;
		let accepted = |a: &AssetId| rates.get(a).copied().filter(|r| *r > 0);
		let fee_asset = match fee_asset {
			Some(a) => {
				accepted(&a).ok_or_else(|| Self::not_accepted(a))?;
				a
			},
			None if accepted(&h_asset).is_some() => h_asset,
			None => self.choose_fee_asset(h_asset, &self.fee_holdings()?)?,
		};
		let fee_rate = accepted(&fee_asset).expect("accepted") as u128;
		let earlier_value = match &h.earlier {
			Some(e) => self.chain.mempool_entry(&e.txid())?.map(|m| m.fee_value).unwrap_or(0),
			None => 0,
		};
		let (change, change_key) = self.change_key()?;
		let mut coin: Option<(OutPoint, TxOut, Keypair)> = None;
		let mut anchors: Vec<(OutPoint, TxOut, Keypair)> = vec![];
		let mut fee = 1u64;
		for _ in 0..32 {
			let mut inputs = vec![(h.outpoint, h.out.clone(), h.key)];
			inputs.extend(anchors.iter().cloned());
			if let Some(c) = &coin {
				inputs.push(c.clone());
			}
			let tx = Self::child_tx(&inputs, &change, fee_asset, fee)?;
			let vsize = Self::signed_vsize(&tx, &(0..inputs.len()).collect::<Vec<_>>());
			// The package's value at `rate`, less what its ancestors pay; at
			// least the child's own share, and past a child it replaces.
			let package = ((rate as u128 * (h.entry.ancestor_vsize + vsize) as u128).div_ceil(1000)) as u64;
			let mut need = package.saturating_sub(h.entry.ancestor_fee_value).max((rate as u128 * vsize as u128).div_ceil(1000) as u64);
			if h.earlier.is_some() {
				need = need.max(earlier_value.saturating_add((floor as u128 * vsize as u128).div_ceil(1000) as u64).saturating_add(1));
			}
			let need_atoms = ((need as u128 * 100_000_000).div_ceil(fee_rate)).min(u64::MAX as u128) as u64 + 1;
			if let Some(m) = max_fee {
				if need_atoms > m {
					return Err(Error::Refused(format!("speeding {} up to {} a kvB costs {} of asset {}, above the {} allowed", txid, rate,
						need_atoms, fee_asset, m)));
				}
			}
			let held: u64 = inputs.iter().filter_map(|(_, o, _)| value_of(o)).filter(|(a, _)| *a == fee_asset).map(|(_, v)| v).sum();
			if held < need_atoms {
				if coin.is_none() {
					if let Some(i) = more.iter().position(|o| o.out.asset.explicit() == Some(fee_asset)) {
						let o = more.remove(i);
						anchors.push((o.outpoint, o.out, o.key));
						continue;
					}
				}
				if coin.is_some() {
					return Err(Error::Refused(format!("speeding {} up needs {} of asset {}, more than the wallet's largest coin of it on the \
						chain and the output it spends hold", txid, need_atoms, fee_asset)));
				}
				let c = self.fee_candidates()?.into_iter()
					.filter(|(op, o, _)| *op != h.outpoint && o.asset.explicit() == Some(fee_asset))
					.max_by_key(|(_, o, _)| o.value.explicit().unwrap_or(0))
					.ok_or_else(|| Error::Refused(format!("speeding {} up needs a coin of an asset the network takes for fees, {}: the \
						wallet holds none on the chain{}", txid, fee_asset, if fee_asset == h_asset { " beyond the output it spends" } else { "" })))?;
				coin = Some(c);
				continue;
			}
			if fee >= need_atoms {
				let mut tx = tx;
				for (i, (_, o, k)) in inputs.iter().enumerate() {
					self.sign_p2wpkh(&mut tx, i, o, k);
				}
				let child = self.chain.broadcast_any_fee(&tx)?;
				let _ = change_key;
				return Ok(json!({
					"txid": txid.to_string(), "child": child.to_string(), "spends": format!("{}:{}", h.outpoint.txid, h.outpoint.vout),
					"second_input": coin.as_ref().map(|(op, _, _)| format!("{}:{}", op.txid, op.vout)),
					"other_outputs": anchors.iter().map(|(op, _, _)| format!("{}:{}", op.txid, op.vout)).collect::<Vec<_>>(),
					"replaced": h.earlier.as_ref().map(|e| e.txid().to_string()),
					"rate_per_kvb": rate, "fee": {"asset": fee_asset.to_string(), "amount": fee.to_string()},
					"package": {"vsize": h.entry.ancestor_vsize + vsize, "ancestors_paid": h.entry.ancestor_fee_value, "child_pays": need},
					"asset_of_output": h_asset.to_string(), "output_value": h_value.to_string(),
				}));
			}
			fee = need_atoms;
		}
		Err(Error::Refused(format!("no child of {} could be sized", txid)))
	}

	/// A child spending `inputs` (each an outpoint, its output and its key),
	/// paying `fee` of `fee_asset`, every other atom back to `change`, one
	/// output an asset. Change of the fee asset too small to be worth an
	/// output goes to the fee.
	fn child_tx(inputs: &[(OutPoint, TxOut, Keypair)], change: &Script, fee_asset: AssetId, fee: u64) -> Result<Transaction, Error> {
		let mut by: std::collections::BTreeMap<AssetId, u64> = Default::default();
		for (_, o, _) in inputs {
			let (a, v) = value_of(o).ok_or_else(|| Error::Refused("an input of the child is not explicit".into()))?;
			*by.entry(a).or_default() += v;
		}
		let mut fee = fee;
		let mut output = vec![];
		for (a, v) in by {
			let left = if a == fee_asset { v.saturating_sub(fee) } else { v };
			if a == fee_asset && left < super::exit::CHILD_DUST {
				fee = fee.saturating_add(left);
				continue;
			}
			if left > 0 {
				output.push(TxOut {
					asset: elements::confidential::Asset::Explicit(a),
					value: elements::confidential::Value::Explicit(left),
					nonce: elements::confidential::Nonce::Null,
					script_pubkey: change.clone(),
					witness: Default::default(),
				});
			}
		}
		output.push(TxOut::new_fee(fee, fee_asset));
		Ok(Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: inputs.iter().map(|(op, _, _)| TxIn { previous_output: *op, sequence: REPLACEABLE, ..Default::default() }).collect(),
			output,
		})
	}

	/// The exit of `leaf_id` sped up when a transaction it needs has waited
	/// [`STUCK_BLOCKS`] blocks in the mempool (and as long since its last
	/// raise): its deepest waiting transaction, at twice the node's relay
	/// floor doubled once for each earlier raise, at most [`MAX_RAISES`]
	/// times. `None` when nothing waits that long.
	pub(crate) fn speed_up_exit(&mut self, leaf_id: &str) -> Result<Option<Value>, Error> {
		let Some((state, j, claim)) = self.store.exit(leaf_id)? else { return Ok(None) };
		let mut v: Value = serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?;
		let mut txids: Vec<Txid> = v[STEPS].as_array().into_iter().flatten()
			.filter_map(|t| t.as_str().and_then(|t| Txid::from_str(t).ok())).collect();
		for t in v["txs"].as_array().into_iter().flatten() {
			let bytes = super::chain::unhex(t.as_str().unwrap_or(""))?;
			let tx: Transaction = elements::encode::deserialize(&bytes).map_err(|e| Error::Store(e.to_string()))?;
			if !txids.contains(&tx.txid()) {
				txids.push(tx.txid());
			}
		}
		if let Some(c) = claim.as_deref().and_then(|c| Txid::from_str(c).ok()) {
			txids.push(c);
		}
		if txids.is_empty() {
			return Ok(None);
		}
		let tip = self.chain.tip()?.height;
		if !v[SEEN].is_object() {
			v[SEEN] = json!({});
		}
		let mut stuck = None;
		let mut changed = false;
		for t in &txids {
			let (in_block, in_mempool) = self.chain.whereabouts(t)?;
			if in_block || !in_mempool {
				continue;
			}
			let key = t.to_string();
			let first = match v[SEEN][&key].as_u64() {
				Some(h) => h,
				None => {
					v[SEEN][&key] = json!(tip);
					changed = true;
					tip
				},
			};
			if tip >= first + STUCK_BLOCKS {
				stuck = Some(*t);
			}
		}
		let raises = v[RAISES].as_u64().unwrap_or(0);
		let recent = v[RAISED_AT].as_u64().is_some_and(|h| tip < h + STUCK_BLOCKS);
		let save = |v: &Value, s: &Wallet| s.store.set_exit(leaf_id, &state, &v.to_string(), claim.as_deref());
		let Some(t) = stuck.filter(|_| !recent && raises < MAX_RAISES) else {
			if changed {
				save(&v, self)?;
			}
			return Ok(None);
		};
		let floor = self.chain.relay_floor_value()?;
		let rate = floor.saturating_mul(2u64.saturating_pow(raises as u32 + 1));
		let fee_asset = v["fee_asset"].as_str().and_then(|a| AssetId::from_str(a).ok());
		let r = match self.speed_up(t, fee_asset, Some(rate), None) {
			Ok(r) => r,
			// A fee asset the exit named that the node no longer takes:
			// the wallet chooses another.
			Err(_) if fee_asset.is_some() => self.speed_up(t, None, Some(rate), None)?,
			Err(e) => {
				self.store.refused(&format!("speeding up the exit of {}", leaf_id), &e.to_string())?;
				save(&v, self)?;
				return Err(e);
			},
		};
		v[RAISES] = json!(raises + 1);
		v[RAISED_AT] = json!(tip);
		save(&v, self)?;
		if let Some(row) = self.store.coin(leaf_id)? {
			self.store.set_coin_state(leaf_id, &row.state, &format!("its exit waited in the mempool for {} blocks: the wallet sped it up \
				by {} at {} a kvB", STUCK_BLOCKS, r["child"].as_str().unwrap_or(""), rate))?;
		}
		Ok(Some(r))
	}

	/// Whether a sender other than the wallet signed into the lineage of
	/// `record` since its last round or board: a coin received out of round,
	/// which its senders together with the operator could spend again until
	/// it is refreshed. The change of the wallet's own payment from a coin of
	/// a round is not.
	fn received_from_another(&self, record: &CoinRecord) -> Result<bool, Error> {
		let inputs: Vec<&CoinRecord> = match record {
			CoinRecord::Transfer(t) => t.inputs.iter().map(|i| &i.coin).collect(),
			CoinRecord::Fill(_) => return Ok(true),
			_ => return Ok(false),
		};
		for c in inputs {
			let (owner, nonce) = owner_of(c);
			if self.keys.leaf_xonly(&nonce)? != owner || self.received_from_another(c)? {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// Whether the coins the wallet received out of round should be given
	/// up in a refresh now ([`Self::refresh_received`]), and why: each rule
	/// of [`REFRESH_RULES`] that holds, with the coins it concerns. A
	/// received coin given up in a round is not the wallet's to spend until
	/// that round is final, so a wallet in use refreshes only when it must:
	///
	/// - `arriving`: while the wallet sets an instant limit
	///   ([`super::places`]), a received coin past it, or one the node does
	///   not value: it is the wallet's to spend once a round has refreshed
	///   it, so it goes into the next;
	/// - `depth`: a received coin one reassignment short of the operator's
	///   depth limit, which cannot be paid on again out of round;
	/// - `exposure`: more than half of what the wallet may hold out of round
	///   (its instant limit while it sets one, counting its counted coins,
	///   which the rule then names; else [`Self::exposure`]: its instant
	///   budget, else the bond), over every asset at the node's rates; or,
	///   always, when the node has no rate for the bond's own asset (named as
	///   `bond_asset`, with or without an instant limit: the bond backs
	///   nothing the wallet can weigh), or, without an instant limit, for an
	///   asset held out of round (`unpriced` names every such asset): what
	///   cannot be valued is refreshed, every received coin (`coins`);
	/// - `expiry`: a received coin inside its refresh window
	///   ([`CoinDates`]: from `refresh_from` until its exit deadline);
	/// - `idle`: the person has left the wallet alone `idle_seconds` of at
	///   least [`REFRESH_IDLE`] (the caller counts them);
	/// - `shape`: a live coin of the wallet's, received or not, within three
	///   reassignments of the operator's depth limit: a trade from it that
	///   gives part of it first shapes a coin of exactly what it gives,
	///   which such a coin cannot make ([`Error::SettleFirst`]). Named at
	///   once while the wallet holds another coin of its asset with room to
	///   shape, which the next trade takes ([`super::pay::shape_order`]
	///   uses up one coin's room before the next), so the asset is never
	///   all in a round at once; otherwise only once the person has left the
	///   wallet alone that long. While the person uses the wallet, only a
	///   coin the operator refreshes for nothing now is named, and the rule
	///   says so (`max_fee_ppm` 0): nobody asked for that refresh, so it
	///   costs nobody anything. Its coins go through the next round by
	///   [`Self::settle_first`] with `spread` ([`Self::spread_of`]), so the
	///   next trades from them go at once.
	///
	/// Trade proceeds ([`super::places`]) are received coins to these rules:
	/// `depth`, `expiry` and `shape` (a coin within 3 reassignments of the
	/// depth limit, while a suitable sibling remains) name them, and `idle`
	/// gives them up. No other rule gives them up while the person uses
	/// the wallet otherwise, as none needs to: they pay at once inside the Arca, over Lightning and on the
	/// chain, and trade on at once, so an upkeep refresh would hold them in
	/// a round nobody asked for. The one spend that waits for their round,
	/// the leg of a cross-chain swap paid to another party, names them in its
	/// refusal ([`Error::SettleFirst`], which `settle_first` puts through),
	/// and a leg the wallet locks over Lightning puts them through the next
	/// round itself ([`Self::lightning_pay_spend`]).
	///
	/// What goes now (`give_up`): while the wallet sets an instant limit,
	/// the coins the rules name and no other (each rule's own: the arriving
	/// coins, those near the depth limit or their expiry, the counted coins
	/// `exposure` weighs), and every received coin only for `idle`; so a
	/// counted coin or trade proceeds no rule names stay spendable while an
	/// arriving payment is refreshed. Without a limit, every received coin
	/// with any rule but `shape`. To those, the `shape` rule's coins; and one
	/// coin of an asset is kept back as [`Self::kept_back`] says.
	///
	/// Beside the rules, `home_blocked` ([`Self::home_blocked`]): the coins
	/// held off the chain, received or not, that `sync` takes home now (from
	/// their `home_from`; a leaf received over Lightning from its claim's
	/// home date; after a stop of the operator's signer, from three days
	/// before their exit date, or at once while they have none) but cannot,
	/// since each one's exit takes a fee coin the wallet does not hold, with
	/// the assets the node takes for one now (`fee_assets`); `null` while
	/// there is none, and when the node does not answer what it reads (the
	/// answer stands without it). No refresh brings such a coin home (from
	/// its exit date the operator takes it into no round), so `needed` does
	/// not count it: its action is an on-chain coin in one of those assets.
	///
	/// Asks nothing of the operator but its `info`, and signs nothing.
	pub fn refresh_needed(&self, idle_seconds: Option<u64>) -> Result<Value, Error> {
		self.refresh_needed_in(idle_seconds, |w| w.places())
	}

	/// [`Self::refresh_needed`], reading the coins' places with `places`
	/// while the wallet sets an instant limit.
	pub(crate) fn refresh_needed_in(&self, idle_seconds: Option<u64>, places: impl FnOnce(&Self) -> Result<super::places::Places, Error>)
		-> Result<Value, Error>
	{
		let info = self.server_info()?;
		let now = self.now()?.to_consensus_u32();
		// The coins the upkeep may reason about: the wallet's live coins, less
		// those held out as spent by another device of the wallet until a
		// catch-up settles them ([`Self::spent_elsewhere`]). Such a coin is
		// not the wallet's to move, so it neither counts toward any rule nor is
		// given up by one; every rule below reads this list alone.
		let elsewhere = self.spent_elsewhere()?;
		let live: Vec<super::store::CoinRow> = self.store.coins_in("live")?.into_iter().filter(|c| !elsewhere.contains(&c.leaf_id)).collect();
		let mut received = vec![];
		for c in live.iter().cloned() {
			if !matches!(c.kind.as_str(), "transfer" | "fill") || super::resting::is_order_coin(&c) {
				continue;
			}
			let record = Self::record_of(&c)?;
			if self.received_from_another(&record)? {
				received.push((c, record));
			}
		}
		let mut reasons = vec![];
		let places = if self.own_instant_limit()?.is_some() { Some(places(self)?) } else { None };
		if let Some(p) = &places {
			let arriving: Vec<String> = p.coins.iter()
				.filter(|(c, _, pl)| *pl == super::places::Place::Arriving && c.state == "live" && !elsewhere.contains(&c.leaf_id))
				.map(|(c, ..)| c.leaf_id.clone()).collect();
			if !arriving.is_empty() {
				reasons.push(json!({"rule": "arriving", "coins": arriving,
					"why": "a received coin is past the wallet's instant limit, or not valued by its node: it is the wallet's once refreshed"}));
			}
		}
		if !received.is_empty() {
			if let Some(limit) = super::pay::depth_limit(&info) {
				let deep: Vec<String> = received.iter().filter(|(_, r)| super::wallet::record_hops(r) + 1 >= limit)
					.map(|(c, _)| c.leaf_id.clone()).collect();
				if !deep.is_empty() {
					reasons.push(json!({"rule": "depth", "coins": deep,
						"why": format!("a received coin is one reassignment short of the operator's depth limit, {}", limit)}));
				}
			}
			let received_ids = || -> Vec<String> { received.iter().map(|(c, _)| c.leaf_id.clone()).collect() };
			// What a held coin counts is not the wallet's exposure here.
			let held_counts = |p: &super::places::Places| -> u128 {
				elsewhere.iter().filter_map(|l| p.counted_of.get(l)).sum()
			};
			if let Some((p, limit)) = places.as_ref().and_then(|p| p.limit.as_ref().map(|l| (p, l))) {
				let counted = p.counted.saturating_sub(held_counts(p));
				// A bond the node cannot value makes the limit 0, and a coin
				// counted while it could still counts: what the wallet counts
				// may then read 0 of 0. It cannot be weighed, so it is refreshed.
				if let Some(a) = self.bond_unpriced(&info)? {
					reasons.push(unpriced_reason(vec![a.to_string()], Some(a.to_string()), received_ids()));
				} else if counted.saturating_mul(2) > limit.value {
					// The coins it weighs: the received coins counted, live. Trade
					// proceeds and arriving coins count nothing toward it.
					let ids: std::collections::BTreeSet<&String> = received.iter().map(|(c, _)| &c.leaf_id).collect();
					let coins: Vec<String> = p.coins.iter()
						.filter(|(c, _, pl)| *pl == super::places::Place::Counted && c.state == "live" && ids.contains(&c.leaf_id))
						.map(|(c, ..)| c.leaf_id.clone()).collect();
					reasons.push(json!({"rule": "exposure", "held": counted.to_string(), "limit": limit.value.to_string(), "coins": coins,
						"why": format!("the wallet counts {} of its instant limit of {} (reference atoms at its node's rates), past half", counted,
						limit.value)}));
				}
			} else if let Some(mut e) = self.exposure()? {
				if !elsewhere.is_empty() {
					let rates = self.chain.fee_rates()?;
					let held: u128 = self.store.coins_in("live")?.iter().filter(|c| elsewhere.contains(&c.leaf_id))
						.filter_map(|c| AssetId::from_str(&c.asset).ok().and_then(|a| rates.get(&a)).map(|r| c.value as u128 * *r as u128 / 100_000_000))
						.sum();
					e.held = e.held.saturating_sub(held);
				}
				if !e.unpriced.is_empty() {
					reasons.push(unpriced_reason(e.unpriced, e.bond_unpriced, received_ids()));
				} else if e.held.saturating_mul(2) > e.limit {
					reasons.push(json!({"rule": "exposure", "held": e.held.to_string(), "limit": e.limit.to_string(),
						"why": format!("the wallet holds out of round {} of the {} it may hold (reference atoms at its node's rates), past half", e.held, e.limit)}));
				}
			}
			// Inside the coin's own refresh window ([`CoinDates`]): from its
			// `refresh_from` until its exit deadline, after which the operator
			// takes it into no round and it goes home instead.
			let soon: Vec<String> = received.iter()
				.filter(|(c, _)| CoinDates::of(c.expiry).is_some_and(|d| d.refresh_from <= now && now < d.exit_by))
				.map(|(c, _)| c.leaf_id.clone()).collect();
			if !soon.is_empty() {
				reasons.push(json!({"rule": "expiry", "coins": soon, "why": "a received coin is close to its expiry"}));
			}
			if let Some(idle) = idle_seconds.filter(|i| *i >= REFRESH_IDLE) {
				reasons.push(json!({"rule": "idle", "why": format!("the wallet has been left alone {} s", idle)}));
			}
		}
		if let (Some(limit), true) = (super::pay::depth_limit(&info), places.is_some()) {
			let idle = idle_seconds.is_some_and(|i| i >= REFRESH_IDLE);
			let mut by_asset: std::collections::BTreeMap<String, Vec<String>> = Default::default();
			for c in &live {
				if !matches!(c.kind.as_str(), "transfer" | "fill") || super::resting::is_order_coin(c) || self.channel_worth(c)?.is_some() {
					continue;
				}
				if Self::record_of(c).is_ok_and(|r| super::wallet::record_hops(&r) + 3 > limit) {
					by_asset.entry(c.asset.clone()).or_default().push(c.leaf_id.clone());
				}
			}
			let mut deep = vec![];
			for (asset, coins) in by_asset {
				// While the person uses the wallet, only while a coin of the asset
				// with room to shape stays live beside them: the asset is never
				// all in a round at once, and the next trade goes from that coin.
				let keeps = |w: &Self| -> Result<bool, Error> {
					let a = AssetId::from_str(&asset).map_err(|e| Error::Store(e.to_string()))?;
					Ok(w.coins_to_give(a, super::places::Spend::Trade)?.iter()
						.any(|c| c.coin.hops + 3 <= limit && !coins.contains(&c.row.leaf_id)))
				};
				if idle {
					deep.extend(coins);
				} else if keeps(self)? {
					// Nobody asked for it: only a coin the operator refreshes for
					// nothing now goes while the person uses the wallet. One it
					// charges for waits for the trade that needs it, whose
					// ticket shows that fee.
					for c in coins {
						if self.refresh_quote(std::slice::from_ref(&c), Some(0)).is_ok() {
							deep.push(c);
						}
					}
				}
			}
			if !deep.is_empty() {
				let mut rule = json!({"rule": "shape", "coins": deep, "spread": true,
					"why": format!("a coin is within three reassignments of the operator's depth limit, {}, so no part of it can be traded \
					out of round", limit)});
				if !idle {
					rule["max_fee_ppm"] = json!(0);
				}
				reasons.push(rule);
			}
		}
		// What goes now: the received coins the rules name (with an instant
		// limit, each rule's own coins and no other, every received coin only
		// for `idle`; without one, every received coin with any rule but
		// `shape`) and the `shape` rule's coins; and, so no asset is all in a
		// round at once, one coin of each asset kept back when they would be
		// every coin of it the wallet can spend now and it can spend more
		// than one (one with room to shape first, the largest).
		let received_ids: Vec<String> = received.iter().map(|(c, _)| c.leaf_id.clone()).collect();
		let mut give = give_up_of(&reasons, &received_ids, places.as_ref().is_some_and(|p| p.limit.is_some()));
		let shaped: Vec<String> = reasons.iter().filter(|r| r["rule"] == "shape")
			.flat_map(|r| r["coins"].as_array().cloned().unwrap_or_default()).filter_map(|c| c.as_str().map(String::from)).collect();
		// A coin inside its refresh window goes whatever else does.
		let due: Vec<String> = reasons.iter().filter(|r| r["rule"] == "expiry")
			.flat_map(|r| r["coins"].as_array().cloned().unwrap_or_default()).filter_map(|c| c.as_str().map(String::from)).collect();
		let kept = self.kept_back(&info, &give, &shaped, &due)?;
		give.retain(|l| !kept.contains(l));
		for r in reasons.iter_mut().filter(|r| r["rule"] == "shape") {
			let coins: Vec<Value> = r["coins"].as_array().cloned().unwrap_or_default().into_iter()
				.filter(|c| c.as_str().is_some_and(|l| !kept.contains(&l.to_string()))).collect();
			r["coins"] = json!(coins);
		}
		reasons.retain(|r| r["rule"] != "shape" || r["coins"].as_array().is_some_and(|c| !c.is_empty()));
		// Not a rule: no refresh brings such a coin home, and `needed` does
		// not count it. Its action is a fee coin ([`Self::home_blocked`]).
		// Never in this answer's way: a node that does not answer what it
		// reads leaves it `null`.
		let home_blocked = self.home_blocked_beside(now);
		Ok(json!({
			"needed": !reasons.is_empty(), "reasons": reasons, "rules": REFRESH_RULES,
			"received": received_ids,
			"give_up": give, "kept_back": kept, "home_blocked": home_blocked,
		}))
	}

	/// The coins [`Self::refresh_needed`] keeps back from a refresh of `give`
	/// (received coins) and `shaped` (the `shape` rule's): for each asset,
	/// when they are every coin of it the wallet can spend now, one of them,
	/// so a payment or a trade asked meanwhile is paid at once from it. The
	/// one kept is the largest with room to shape a trade's coin, else the
	/// largest; never one of `due` (inside its refresh window, it goes). It
	/// goes in a later round, with others once another coin of its asset is
	/// spendable again. A wallet holding a single coin of an asset cannot
	/// keep one back: that coin goes as the rules say (the `shape` rule
	/// names it only once the person has left the wallet alone), and a spend
	/// asked meanwhile waits for its round, the wait said.
	fn kept_back(&self, info: &Value, give: &[String], shaped: &[String], due: &[String]) -> Result<Vec<String>, Error> {
		let going: std::collections::BTreeSet<&String> = give.iter().chain(shaped).collect();
		let mut assets: std::collections::BTreeSet<String> = Default::default();
		for l in &going {
			if let Some(c) = self.store.coin(l)? {
				assets.insert(c.asset);
			}
		}
		let limit = super::pay::depth_limit(info);
		let mut kept = vec![];
		for a in assets {
			let asset = AssetId::from_str(&a).map_err(|e| Error::Store(e.to_string()))?;
			let spendable = self.coins_to_give(asset, super::places::Spend::Pay)?;
			// A single coin cannot be kept back from itself: it goes as the
			// rules say, and a spend asked meanwhile waits for it, the wait said.
			if spendable.len() < 2 || spendable.iter().any(|c| !going.contains(&c.row.leaf_id)) {
				continue;
			}
			let roomy = |h: usize| limit.is_none_or(|l| h + 3 <= l);
			let keep = spendable.iter().filter(|c| !due.contains(&c.row.leaf_id))
				.max_by_key(|c| (roomy(c.coin.hops), c.coin.value));
			if let Some(k) = keep {
				kept.push(k.row.leaf_id.clone());
			}
		}
		Ok(kept)
	}

	/// Gives up in the operator's next round the coins the wallet received
	/// out of round and has not refreshed, for a leaf of its own, at the
	/// operator's refresh fee within `max_fee_ppm` (by default the wallet's
	/// bound): a coin held live and final, from a sender other than the
	/// wallet. Only with an operator that takes back a refresh that waits
	/// (`participations.withdraw` in its `info`), and in each asset only as
	/// much as the operator can fund now: what `fundable` says a round can
	/// pay of it, within what its in-flight cap leaves, if it sets one. A
	/// coin the wallet took back from a refresh that waited
	/// ([`Self::withdraw_waited`]) is left for [`RETRY_AFTER`] seconds. A coin
	/// held out as spent by another device of the wallet
	/// ([`Self::spent_elsewhere`]) is left, as [`Self::refresh_needed`] gives
	/// it up by no rule: the operator would refuse the whole participation it
	/// is in, and with it the refresh of the asset's other coins.
	/// Answers what it gave up (`participations`), one per asset, and every
	/// coin it left as it is, with why (`left`).
	pub fn refresh_received(&mut self, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		self.refresh_received_of(max_fee_ppm, None)
	}

	/// [`Self::refresh_received`], of the coins `only` names alone when it
	/// names any: what [`Self::refresh_needed`] gives up now (its
	/// `give_up`), or what one of its rules names (as its `arriving`
	/// coins), the rest staying live to pay with. A coin `only` names is
	/// asked for even while it is held out as spent elsewhere.
	pub fn refresh_received_of(&mut self, max_fee_ppm: Option<u64>, only: Option<&[String]>) -> Result<Value, Error> {
		let info = self.server_info()?;
		let withdraws = Self::operator_withdraws(&info);
		let wall = wall_now();
		let elsewhere = if only.is_none() { self.spent_elsewhere()? } else { Default::default() };
		let mut room: std::collections::BTreeMap<String, Option<u64>> = Default::default();
		let mut take = vec![];
		let mut left = vec![];
		for c in self.store.coins_in("live")? {
			if !matches!(c.kind.as_str(), "transfer" | "fill") || super::resting::is_order_coin(&c) {
				continue;
			}
			if only.is_some_and(|o| !o.contains(&c.leaf_id)) {
				continue;
			}
			let record = Self::record_of(&c)?;
			if !self.received_from_another(&record)? {
				continue;
			}
			if elsewhere.contains(&c.leaf_id) {
				left.push(json!({"leaf_id": c.leaf_id, "why": "held out as spent by another device of the wallet, until a catch-up settles \
					it or its hold ends"}));
				continue;
			}
			if !withdraws {
				left.push(json!({"leaf_id": c.leaf_id, "why": "the operator cannot take back a refresh that waits, so the wallet gives up \
					no received coin in one: it stays live, to pay with"}));
				continue;
			}
			if let Some(t) = self.store.meta(&withdrawn_key(&c.leaf_id))?.and_then(|t| t.parse::<u64>().ok()) {
				if wall < t.saturating_add(RETRY_AFTER) {
					left.push(json!({"leaf_id": c.leaf_id, "why": format!("taken back from a refresh that waited for the operator; \
						tried again {} s after", RETRY_AFTER)}));
					continue;
				}
			}
			// Each coin quoted alone first, so one the operator's schedule or
			// the wallet's bound refuses holds back no other.
			if let Err(e) = self.refresh_quote(std::slice::from_ref(&c.leaf_id), max_fee_ppm) {
				left.push(json!({"leaf_id": c.leaf_id, "why": e.to_string()}));
				continue;
			}
			let r = room.entry(c.asset.clone()).or_insert_with(|| fundable_room(&info, &c.asset));
			match r {
				Some(v) if *v >= c.value => {
					*v -= c.value;
					take.push(c.leaf_id.clone());
				},
				_ => left.push(json!({"leaf_id": c.leaf_id, "why": "the operator cannot fund its refresh now: it stays live, and is \
					given up once the operator can"})),
			}
		}
		if take.is_empty() {
			return Ok(json!({"participations": [], "left": left}));
		}
		let quote = self.refresh_quote(&take, max_fee_ppm)?;
		let mut out = self.participate(quote, None)?;
		for p in out["participations"].as_array().into_iter().flatten() {
			if let Some(pid) = p["participation"].as_str().filter(|_| p.get("error").is_none()) {
				self.store.set_meta(&received_key(pid), &wall.to_string())?;
			}
		}
		out["left"] = json!(left);
		out["refreshed"] = json!(take);
		Ok(out)
	}

	/// Takes back participation `pid`, a refresh (not a take, a
	/// distribution or an offboard), once it has waited [`WITHDRAW_AFTER`]
	/// seconds and the operator's status `st` says it waits for funds or for
	/// the in-flight cap: its coins are live again, to pay with, and each is
	/// given up again no sooner than [`RETRY_AFTER`] seconds later. It waited
	/// from when the wallet gave the coins up ([`Self::refresh_received`]
	/// keeps that), or else from when the wallet recorded the participation,
	/// which covers one made by `participate` and one given up by an earlier
	/// wallet. `None` for any other participation, one that has not waited
	/// so long, one the operator does not withdraw (`not_withdrawable`: run
	/// again after a round that may still return), and one giving up a coin
	/// in its free window,
	/// whose refresh is due: that one waits for the operator's funds; and
	/// every one with an operator that takes no withdrawal.
	pub(crate) fn withdraw_waited(&self, pid: &str, st: &Value) -> Result<Option<Value>, Error> {
		let since = match self.store.meta(&received_key(pid))?.and_then(|t| t.parse::<u64>().ok()) {
			Some(t) => t,
			None => match self.store.participation_created(pid)? {
				Some(t) => t,
				None => return Ok(None),
			},
		};
		let wall = wall_now();
		if st["waiting"].as_str().is_none() || wall < since.saturating_add(WITHDRAW_AFTER) {
			return Ok(None);
		}
		let Some((_, body, given, ..)) = self.store.participation(&pid)? else { return Ok(None) };
		let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
		if !Self::is_refresh(&body) {
			return Ok(None);
		}
		let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
		// A settle a person asked for is never taken back: its coins could pay
		// nothing more as they are ([`Self::keep_settling`]).
		// Likewise, a refresh cancelling a standing swap acceptance is never
		// withdrawn automatically: its coins stay held for the swap until the
		// round completes.
		let asked = self.settle_asked()?;
		let swap_held = self.accepted_swap_coins()?;
		if given.iter().any(|l| asked.contains(l) || swap_held.contains_key(l)) {
			return Ok(None);
		}
		for l in &given {
			if self.store.coin(l)?.is_some_and(|c| c.expiry != u32::MAX && super::round::in_free_window(c.expiry, wall as u32)) {
				return Ok(None);
			}
		}
		if !Self::operator_withdraws(&self.server_info()?) {
			return Ok(None);
		}
		// A re-run is withdrawn only once the round it was in can never
		// return, which its status does not say: the operator answers.
		let mut v = match self.withdraw_participation(pid) {
			Ok(v) => v,
			Err(Error::Server { code, .. }) if code == "not_withdrawable" => return Ok(None),
			Err(e) => return Err(e),
		};
		if v["state"] == "void" {
			for l in v["live_again"].as_array().cloned().unwrap_or_default() {
				if let Some(l) = l.as_str() {
					self.store.set_meta(&withdrawn_key(l), &wall.to_string())?;
				}
			}
			v["note"] = json!(format!("the refresh waited {} s for the operator ({}): taken back, its coins live again; given up again \
				no sooner than {} s from now", wall.saturating_sub(since), st["waiting"].as_str().unwrap_or(""), RETRY_AFTER));
		}
		self.store.delete_meta(&received_key(pid))?;
		Ok(Some(v))
	}
}

#[cfg(test)]
mod give_up_tests {
	use super::*;

	/// arca #756: while the wallet sets an instant limit, each rule gives up
	/// the coins it names and no other, and only `idle` every received coin;
	/// so the arriving rule beside another never takes a counted coin or
	/// trade proceeds no rule names. Without a limit, any rule but `shape`
	/// gives up every received coin.
	#[test]
	fn each_rule_gives_up_its_own_coins_under_an_instant_limit() {
		let received: Vec<String> = ["counted", "proceeds", "arriving", "deep"].map(String::from).to_vec();
		let arriving = json!({"rule": "arriving", "coins": ["arriving"]});
		let expiry = json!({"rule": "expiry", "coins": ["arriving"]});
		let depth = json!({"rule": "depth", "coins": ["deep"]});
		let exposure = json!({"rule": "exposure", "held": "600", "limit": "1000", "coins": ["counted"]});
		let idle = json!({"rule": "idle"});
		let shape = json!({"rule": "shape", "coins": ["proceeds"], "spread": true});
		let give = |rules: &[&Value], limit: bool| give_up_of(&rules.iter().map(|r| (*r).clone()).collect::<Vec<_>>(), &received, limit);
		assert_eq!(give(&[&arriving], true), ["arriving"]);
		assert_eq!(give(&[&arriving, &expiry], true), ["arriving"], "a second rule naming the same coin gives up nothing more");
		assert_eq!(give(&[&arriving, &depth], true), ["arriving", "deep"]);
		assert_eq!(give(&[&arriving, &exposure], true), ["arriving", "counted"], "the counted coins exposure weighs, never the proceeds");
		assert_eq!(give(&[&arriving, &shape], true), ["arriving"], "the shape rule's coins go apart");
		assert_eq!(give(&[&arriving, &idle], true), ["arriving", "counted", "deep", "proceeds"]);
		assert!(give(&[&shape], true).is_empty());
		assert!(give(&[], true).is_empty());
		assert_eq!(give(&[&depth], false), ["arriving", "counted", "deep", "proceeds"]);
		assert!(give(&[&shape], false).is_empty());
	}
}

#[cfg(test)]
mod tests {
	//! What `refresh_needed` and `schedule` say, on a wallet in memory whose
	//! operator and node are faked: of a node with no rate for the bond's
	//! asset, and of a coin due home whose exit takes a fee coin the wallet
	//! does not hold.
	//!
	//! The received coins here rest on another's board and carry no valid
	//! signatures, which nothing read here checks. Where `refresh_needed` is
	//! asked with a rule speaking, a coin of the asset kept back is chosen
	//! among those the wallet can spend, which reads each one's record
	//! against the chain; a coin past its exit date is none of those, so the
	//! coins `refresh_needed` is asked of here are past it, which also keeps
	//! the `expiry` rule silent.

	use std::collections::BTreeMap;
	use std::io::{BufRead, BufReader, Read, Write};
	use std::sync::{Arc, Mutex};

	use arca_covenant::bond::BondPolicy;
	use arca_covenant::{BoardRecord, Chain, CoinRecord, ExplicitOutput, NewLeaf, Pair, RelativeTime, Template, Transfer, TransferInput,
		WalletPolicy};
	use elements::hashes::Hash as _;
	use elements::secp256k1_zkp::schnorr::Signature;
	use elements::secp256k1_zkp::{Keypair, Secp256k1, XOnlyPublicKey};
	use elements::{AssetId, Transaction, TxOut};
	use serde_json::{json, Value};

	use super::super::chain::hex;
	use super::super::keys::{p2wpkh, RECEIVE};
	use super::super::store::CoinRow;
	use super::super::wallet::{operator_answering, wallet_at_for_tests, CoinDates, Wallet, HOME_FROM, HOME_WINDOW, LAST_SYNC, ROLLED_BACK};

	/// The chain's median time.
	const NOW: u32 = 1_800_000_000;

	/// What the fake node shows: its fee whitelist (asset id → rate) and the
	/// transactions of its one block, every output of them unspent; the
	/// methods it answers with an error (`fail`), as a node that is down.
	#[derive(Default)]
	struct Node {
		rates: BTreeMap<String, u64>,
		txs: Vec<Transaction>,
		fail: Vec<&'static str>,
	}

	/// A node answering from `state`, read at each request: its URL.
	fn node(state: Arc<Mutex<Node>>) -> String {
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let s = state.lock().unwrap();
				let (id, method, params) = (call["id"].clone(), call["method"].as_str().unwrap_or(""), &call["params"]);
				let tx = |p: &Value| s.txs.iter().find(|t| Some(t.txid().to_string().as_str()) == p.as_str()).cloned();
				if s.fail.contains(&method) {
					return json!({"id": id, "result": null, "error": {"code": -1, "message": format!("{} failed", method)}});
				}
				let mut blk = elements::Block {
					header: elements::BlockHeader {
						version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(), merkle_root: elements::TxMerkleNode::all_zeros(),
						time: NOW, height: 5, ext: Default::default(), bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())), pos_witness: None,
					},
					txdata: s.txs.clone(),
				};
				super::super::chain::commit_block_witnesses(&mut blk);
				let block = blk.block_hash().to_string();
				let header_hex = hex(&elements::encode::serialize(&blk.header));
				let block_hex = hex(&elements::encode::serialize(&blk));
				let result = match method {
					"getblockchaininfo" => json!({"chain": "elementsregtest", "blocks": 5, "headers": 5, "bestblockhash": block,
						"mediantime": NOW, "initialblockdownload": false}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" | "getsupervisedassets" => json!([]),
					"getfeeexchangerates" => json!(s.rates),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
					"getblockhash" => json!(block),
					"getblock" => json!(block_hex),
					"getblockheader" if params[1] == json!(false) => json!(header_hex),
					"getblockheader" => json!({"hash": block, "confirmations": 1, "height": 5, "mediantime": NOW, "poscertified": true}),
					"getrawtransaction" => match tx(&params[0]) {
						Some(t) if params[1] == json!(true) => json!({"txid": t.txid().to_string(), "hex": hex(&elements::encode::serialize(&t)),
							"blockhash": block, "confirmations": 1}),
						Some(t) => json!(hex(&elements::encode::serialize(&t))),
						None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}}),
					},
					"gettxout" => match tx(&params[0]) {
						Some(_) => json!({"value": 1}),
						None => Value::Null,
					},
					"scantxoutset" => {
						let wanted: Vec<String> = params[1].as_array().cloned().unwrap_or_default().iter()
							.filter_map(|d| d.as_str().and_then(|d| d.strip_prefix("raw(")).and_then(|d| d.strip_suffix(')')).map(String::from))
							.collect();
						let mut unspents = vec![];
						for t in &s.txs {
							for (i, o) in t.output.iter().enumerate() {
								let script = hex(o.script_pubkey.as_bytes());
								if wanted.contains(&script) {
									unspents.push(json!({"txid": t.txid().to_string(), "vout": i, "scriptPubKey": script, "height": 5}));
								}
							}
						}
						json!({"success": true, "bestblock": block, "unspents": unspents})
					},
					other => return json!({"id": id, "result": null, "error": {"code": -32601, "message": format!("Method not found: {}", other)}}),
				};
				json!({"id": id, "result": result, "error": null})
			};
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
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
				if reader.read_exact(&mut body).is_err() {
					continue;
				}
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		url
	}

	fn xonly(b: u8) -> XOnlyPublicKey {
		Keypair::from_seckey_slice(&Secp256k1::new(), &[b; 32]).unwrap().x_only_public_key().0
	}

	fn asset(b: u8) -> AssetId {
		AssetId::from_slice(&[b; 32]).unwrap()
	}

	/// A transaction of the node's block paying `value` of `asset` to `script`.
	fn paying(asset: AssetId, value: u64, script: elements::Script) -> Transaction {
		Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![Default::default()], output: vec![TxOut {
			asset: elements::confidential::Asset::Explicit(asset), value: elements::confidential::Value::Explicit(value),
			nonce: elements::confidential::Nonce::Null, script_pubkey: script, witness: Default::default(),
		}] }
	}

	/// The operator's bond of `value` of `asset`, as its `info` names it, and
	/// its coin, which the node shows unspent and final.
	fn bond(asset: AssetId, value: u64) -> (Value, Transaction) {
		let policy = BondPolicy::new(Chain::new(elements::BlockHash::all_zeros()), xonly(7), xonly(3), RelativeTime::from_units(6_000).unwrap())
			.unwrap();
		let tx = paying(asset, value, policy.script_pubkey());
		(json!({"withdraw_key": xonly(3).to_string(), "notice_units": 6_000, "script_pubkey": hex(policy.script_pubkey().as_bytes()),
			"outpoint": format!("{}:0", tx.txid())}), tx)
	}

	/// The operator's `info`, of the chain and key [`wallet_at_for_tests`]
	/// pins, naming `bond` (or none).
	fn info(bond: Value) -> Value {
		json!({"genesis_hash": elements::BlockHash::all_zeros().to_string(), "operator": xonly(7).to_string(), "signer_record": null,
			"finality": {"anchor_depth": 0}, "bond": bond})
	}

	/// A coin of `value` of `asset` the wallet received out of round, of
	/// service expiry `expiry`: a sender's board reassigned to it.
	fn received(n: u8, asset: AssetId, value: u64, expiry: u32) -> CoinRow {
		let sig = Signature::from_slice(&[1u8; 64]).unwrap();
		let board = BoardRecord {
			template: Template::Board1, owner: xonly(2), owner_nonce: [n; 32], operator_nonce: [3; 32],
			exit_delay: RelativeTime::from_units(1).unwrap(), asset, value: value + 200,
			chain: Chain::new(elements::BlockHash::all_zeros()), operator: xonly(7), landing: None,
		};
		let leaf = NewLeaf { lock_landing: None,
			lock: None, owner: xonly(5), owner_nonce: [5; 32], creator_nonce: [6; 32],
			exit_delay: RelativeTime::from_units(1).unwrap(), htlc: None, landing: None, v2: false,
		};
		let record = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: CoinRecord::Board(board), checkpoint_value: value + 100,
				checkpoint: Pair { operator: sig, owner: sig }, reassignment: Pair { operator: sig, owner: sig },
				exit: false, lock: None,
			}],
			outputs: vec![ExplicitOutput::new(asset, value, elements::Script::new())],
			index: 0, leaf,
		}));
		CoinRow {
			leaf_id: format!("{:02x}", n).repeat(32), owner_nonce: [n; 32], kind: "transfer".into(), asset: asset.to_string(), value,
			record: record.to_bytes().unwrap(), salt: [n ^ 0xff; 32], state: "live".into(), note: String::new(), expiry, bases: vec![],
			spent_by: None,
		}
	}

	/// A board of the wallet's own of `value` of `asset`, in state `state`,
	/// of service expiry `expiry` (`u32::MAX` while it is in no block: no
	/// dates yet).
	fn board(n: u8, asset: AssetId, value: u64, expiry: u32, state: &str) -> CoinRow {
		let record = CoinRecord::Board(BoardRecord {
			template: Template::Board1, owner: xonly(n), owner_nonce: [n; 32], operator_nonce: [3; 32],
			exit_delay: RelativeTime::from_units(1).unwrap(), asset, value, chain: Chain::new(elements::BlockHash::all_zeros()),
			operator: xonly(7), landing: None,
		});
		CoinRow {
			leaf_id: format!("{:02x}", n).repeat(32), owner_nonce: [n; 32], kind: "board".into(), asset: asset.to_string(), value,
			record: record.to_bytes().unwrap(), salt: [n ^ 0xff; 32], state: state.into(), note: String::new(), expiry, bases: vec![],
			spent_by: None,
		}
	}

	/// A service expiry whose exit date is `exit_by`.
	fn expiry_for(exit_by: u32) -> u32 {
		exit_by + WalletPolicy::EXIT_DEADLINE
	}

	/// A wallet whose operator answers `info` and whose node shows `node`,
	/// holding `coins`, synced last now.
	fn wallet(info: Value, node_state: &Arc<Mutex<Node>>, coins: &[CoinRow]) -> Wallet {
		let w = wallet_at_for_tests(&operator_answering(info), &node(node_state.clone()));
		for c in coins {
			// The request the coin paid, used: no request waits.
			w.store.put_nonce(&c.owner_nonce, &xonly(c.owner_nonce[0]).serialize(), "receive").unwrap();
			w.store.use_nonce(&c.owner_nonce, &c.leaf_id).unwrap();
			w.store.put_coin(c).unwrap();
		}
		w.store.set_meta(LAST_SYNC, &NOW.to_string()).unwrap();
		w
	}

	/// What a command starting now reads: the operator's record taken as
	/// witnessed, and the node read anew.
	fn anew(w: &Wallet) {
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		w.chain.new_command();
		w.chain.drop_view();
	}

	fn rates(pairs: &[(AssetId, u64)]) -> BTreeMap<String, u64> {
		pairs.iter().map(|(a, r)| (a.to_string(), *r)).collect()
	}

	fn needed(w: &Wallet) -> Value {
		anew(w);
		let v = w.refresh_needed(Some(0)).unwrap();
		println!("refresh_needed: {}", v);
		v
	}

	fn schedule(w: &Wallet) -> Value {
		anew(w);
		let v = w.sync_schedule().unwrap();
		println!("schedule: {}", v);
		v
	}

	fn rules(v: &Value) -> Vec<String> {
		v["reasons"].as_array().unwrap().iter().map(|r| r["rule"].as_str().unwrap().to_string()).collect()
	}

	fn blocked(v: &Value) -> Vec<String> {
		v["home_blocked"]["coins"].as_array().cloned().unwrap_or_default().iter()
			.map(|c| c["leaf_id"].as_str().unwrap().to_string()).collect()
	}

	/// #730: a wallet holding a received coin out of round, whose node loses
	/// its rate for the bond's asset (an empty whitelist, a price feed down,
	/// or a rate of 0), is told to refresh it, by the `exposure` rule naming
	/// that asset, as for any asset held out of round the node does not
	/// price. With every rate it holds far less than half the bond, and
	/// nothing is needed.
	#[test]
	fn no_rate_for_the_bonds_asset_asks_for_a_refresh() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		let (b, bond_tx) = bond(x, 10_000_000);
		let coin = received(0x31, y, 100_000, expiry_for(NOW - 3_600));
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000), (y, 100_000_000)]), txs: vec![bond_tx], ..Default::default() }));
		let w = wallet(info(b), &state, std::slice::from_ref(&coin));

		let v = needed(&w);
		assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(false), vec![]), "every rate, a small coin: {}", v);
		assert_eq!(v["received"], json!([coin.leaf_id]), "{}", v);
		assert_eq!(v["home_blocked"], Value::Null, "the node takes the coin's asset for fees: {}", v);

		for (label, r) in [("no rate for the bond's asset", rates(&[(y, 100_000_000)])),
			("a rate of 0 for the bond's asset", rates(&[(x, 0), (y, 100_000_000)]))]
		{
			state.lock().unwrap().rates = r;
			let v = needed(&w);
			assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(true), vec!["exposure".to_string()]), "{}: {}", label, v);
			let reason = &v["reasons"][0];
			assert_eq!(reason["unpriced"], json!([x.to_string()]), "{}: {}", label, v);
			assert_eq!(reason["bond_asset"], json!(x.to_string()), "{}: {}", label, v);
			assert_eq!(reason["coins"], json!([coin.leaf_id]), "{}: {}", label, v);
			assert!(reason["why"].as_str().unwrap().contains(&format!("no rate for the bond's asset {}", x)), "{}: {}", label, v);
			assert_eq!(v["give_up"], json!([coin.leaf_id]), "{}: {}", label, v);
			assert_eq!(v["home_blocked"], Value::Null, "{}: {}", label, v);
		}

		// The rate back: nothing needed again.
		state.lock().unwrap().rates = rates(&[(x, 100_000_000), (y, 100_000_000)]);
		assert_eq!(needed(&w)["needed"], false);
	}

	/// #730, with an instant limit: a coin of the bond's asset counted while
	/// the node priced it stays counted, at nothing once it does not, and the
	/// limit drops to 0; the half rule then reads 0 of 0 and said nothing.
	/// The bond's asset without a rate (none, or a rate of 0) asks for the
	/// refresh here too.
	#[test]
	fn no_rate_for_the_bonds_asset_asks_for_a_refresh_under_an_instant_limit() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		let (b, bond_tx) = bond(x, 10_000_000);
		let coin = received(0x32, x, 1_000_000, expiry_for(NOW - 3_600));
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000), (y, 100_000_000)]), txs: vec![bond_tx], ..Default::default() }));
		let w = wallet(info(b), &state, std::slice::from_ref(&coin));
		w.set_instant_limit(Some(5_000_000)).unwrap();

		for (label, r) in [("no rate for the bond's asset", rates(&[(y, 100_000_000)])),
			("a rate of 0 for the bond's asset", rates(&[(x, 0), (y, 100_000_000)]))]
		{
			state.lock().unwrap().rates = rates(&[(x, 100_000_000), (y, 100_000_000)]);
			let v = needed(&w);
			assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(false), vec![]), "{}: counted, a fifth of the limit: {}", label, v);
			anew(&w);
			assert_eq!(w.places().unwrap().of(&coin.leaf_id), Some(super::super::places::Place::Counted), "{}", label);

			state.lock().unwrap().rates = r;
			let v = needed(&w);
			assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(true), vec!["exposure".to_string()]), "{}: {}", label, v);
			assert_eq!(v["reasons"][0]["unpriced"], json!([x.to_string()]), "{}: {}", label, v);
			assert_eq!(v["reasons"][0]["bond_asset"], json!(x.to_string()), "{}: {}", label, v);
			assert_eq!(v["reasons"][0]["coins"], json!([coin.leaf_id]), "{}: every received coin, none can be weighed: {}", label, v);
			assert_eq!(v["give_up"], json!([coin.leaf_id]), "{}: {}", label, v);
			// Past its exit date, in an asset the node no longer takes for
			// fees, with no fee coin: it cannot come home either, and that is
			// said.
			assert_eq!(blocked(&v), vec![coin.leaf_id.clone()], "{}: {}", label, v);
		}
	}

	/// #730, no false alarm: the node's lost rate for the bond's asset asks
	/// for no refresh of a wallet that holds nothing received out of round
	/// (with a coin of its own, or none), nor while the bond does not stand
	/// (the node does not show its coin): `exposure` weighs the bond against
	/// what was received, and there is then none of either to weigh. With
	/// and without an instant limit, the rate gone or 0.
	#[test]
	fn no_rate_for_the_bonds_asset_asks_nothing_without_a_received_coin_or_a_standing_bond() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		let (b, bond_tx) = bond(x, 10_000_000);
		let lost = [("no rate for the bond's asset", rates(&[(y, 100_000_000)])),
			("a rate of 0 for the bond's asset", rates(&[(x, 0), (y, 100_000_000)]))];
		let own = board(0x37, y, 500_000, expiry_for(NOW + 20 * 86_400), "live");
		let coin = received(0x38, y, 100_000, expiry_for(NOW - 3_600));

		// The bond stands; the wallet holds no coin, then one it boarded
		// itself (received from no one).
		for coins in [vec![], vec![own.clone()]] {
			let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000), (y, 100_000_000)]), txs: vec![bond_tx.clone()],
				..Default::default() }));
			let w = wallet(info(b.clone()), &state, &coins);
			for limit in [None, Some(5_000_000)] {
				w.set_instant_limit(limit).unwrap();
				for (label, r) in &lost {
					state.lock().unwrap().rates = r.clone();
					anew(&w);
					assert!(w.bond_unpriced(&w.server_info().unwrap()).unwrap().is_some(), "the bond stands, unpriced: {}", label);
					let v = needed(&w);
					assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(false), vec![]), "{} coins, limit {:?}, {}: {}", coins.len(), limit,
						label, v);
					assert_eq!(v["received"], json!([]), "{}", v);
				}
			}
		}

		// The bond named, its coin not on the node's chain: it does not
		// stand, and a coin received out of round asks for no `exposure`.
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000), (y, 100_000_000)]), ..Default::default() }));
		let w = wallet(info(b), &state, std::slice::from_ref(&coin));
		for limit in [None, Some(5_000_000)] {
			w.set_instant_limit(limit).unwrap();
			for (label, r) in &lost {
				state.lock().unwrap().rates = r.clone();
				anew(&w);
				assert_eq!(w.bond_unpriced(&w.server_info().unwrap()).unwrap(), None, "the bond does not stand: {}", label);
				assert!(w.exposure().unwrap().is_none(), "the bond does not stand: {}", label);
				let v = needed(&w);
				assert_eq!(v["received"], json!([coin.leaf_id]), "{}", v);
				assert!(!rules(&v).contains(&"exposure".to_string()), "limit {:?}, {}: {}", limit, label, v);
			}
		}
	}

	/// The wallet's own change of `value` of `asset`, given up in
	/// participation `p`: paid out of round out of a board of its own, as a
	/// payment of its own pays it back (of its own lineage). Kept in the
	/// wallet's store.
	fn own_change_given(w: &Wallet, n: u8, asset: AssetId, value: u64) -> CoinRow {
		let sig = Signature::from_slice(&[1u8; 64]).unwrap();
		let from = [n ^ 0x80; 32];
		let board = BoardRecord {
			template: Template::Board1, owner: w.keys.leaf_xonly(&from).unwrap(), owner_nonce: from, operator_nonce: [3; 32],
			exit_delay: RelativeTime::from_units(1).unwrap(), asset, value: value + 200,
			chain: Chain::new(elements::BlockHash::all_zeros()), operator: xonly(7), landing: None,
		};
		let leaf = NewLeaf { lock_landing: None,
			lock: None, owner: w.keys.leaf_xonly(&[n; 32]).unwrap(), owner_nonce: [n; 32], creator_nonce: [n; 32],
			exit_delay: RelativeTime::from_units(1).unwrap(), htlc: None, landing: None, v2: false,
		};
		let record = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: CoinRecord::Board(board), checkpoint_value: value + 100,
				checkpoint: Pair { operator: sig, owner: sig }, reassignment: Pair { operator: sig, owner: sig },
				exit: false, lock: None,
			}],
			outputs: vec![ExplicitOutput::new(asset, value, elements::Script::new())],
			index: 0, leaf,
		}));
		let c = CoinRow {
			leaf_id: format!("{:02x}", n).repeat(32), owner_nonce: [n; 32], kind: "transfer".into(), asset: asset.to_string(), value,
			record: record.to_bytes().unwrap(), salt: [n ^ 0xff; 32], state: "given".into(), note: "participation p".into(),
			expiry: expiry_for(NOW + 20 * 86_400), bases: vec![], spent_by: None,
		};
		w.store.put_nonce(&c.owner_nonce, &w.keys.leaf_xonly(&c.owner_nonce).unwrap().serialize(), "receive").unwrap();
		w.store.use_nonce(&c.owner_nonce, &c.leaf_id).unwrap();
		w.store.put_coin(&c).unwrap();
		c
	}

	/// #897: the wallet's own change of 900,000, given up in a participation,
	/// weighs nothing on a bond of 1,000,000 while that participation is in
	/// its round: being submitted, pending, issued, its forfeits being signed,
	/// or void or expired with the coin kept given up by the operator. Beside
	/// a payment of 50,000 received out of round, a payment of 100,000 then
	/// fits. Given up in a participation released, withdrawn, refused or lost
	/// alone, the coin is in no round and counts whole, as a coin on its way
	/// into a trade without its owner's exit does, and the payment is
	/// refused. While an open participation names the coin, the void and
	/// expired participations kept (two hundred here, whose coins lists do
	/// not read) are not read.
	#[test]
	fn a_coin_given_up_to_a_round_weighs_on_the_bond_as_its_participation_stands() {
		let _serial = super::super::chain::gap_serial();
		let x = asset(0x11);
		let (b, bond_tx) = bond(x, 1_000_000);
		let paid = received(0x31, x, 50_000, expiry_for(NOW + 20 * 86_400));
		for (state, in_round) in [("submitting", true), ("pending", true), ("issued", true), ("forfeiting", true), ("void", true),
			("expired", true), ("released", false), ("withdrawn", false), ("refused", false), ("lost", false)]
		{
			let node_state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000)]), txs: vec![bond_tx.clone()], ..Default::default() }));
			let w = wallet(info(b.clone()), &node_state, std::slice::from_ref(&paid));
			let own = own_change_given(&w, 0x41, x, 900_000);
			w.store.put_participation("corrupt-refused", "{}", "not json", "[]").unwrap();
			w.store.set_participation("corrupt-refused", "refused", None, None).unwrap();
			let open = in_round && !matches!(state, "void" | "expired");
			if open {
				for k in 0..200 {
					w.store.put_participation(&format!("old-{}", k), "{}", "not a list", "[]").unwrap();
					w.store.set_participation(&format!("old-{}", k), if k % 2 == 0 { "void" } else { "expired" }, None, None).unwrap();
				}
			}
			w.store.put_participation("p", "{}", &json!([own.leaf_id]).to_string(), "[]").unwrap();
			if state != "submitting" {
				w.store.set_participation("p", state, None, None).unwrap();
			}
			anew(&w);
			let e = w.exposure().unwrap().expect("the bond stands");
			assert_eq!((e.held, e.limit), (if in_round { 50_000 } else { 950_000 }, 1_000_000), "{}", state);
			anew(&w);
			let gate = w.bond_gate(Some((x, 100_000)));
			if in_round {
				assert!(matches!(gate, Ok(None)), "{}: {:?}", state, gate);
			} else {
				assert!(matches!(&gate, Err(super::super::Error::Refused(why)) if why.contains("1050000 atoms")), "{}: {:?}", state, gate);
			}
			if open {
				assert!(w.refused_cache.borrow().is_none(), "{}: no void or expired participation was read", state);
			}
		}
	}

	/// #736: a coin received out of round, past its exit date, in an asset
	/// the node does not take for fees, while the wallet holds no on-chain
	/// coin in an asset it takes: no rule asks for its refresh (the operator
	/// takes it into no round), and `sync` cannot take it home. Both
	/// `refresh_needed` and `schedule` name it (`home_blocked`, with the fee
	/// assets that would bring it home), and `schedule` says why it is due.
	/// It clears once the wallet holds a fee coin, or once the node takes the
	/// coin's asset for fees. A coin far from its home date is not named.
	#[test]
	fn a_coin_due_home_without_a_fee_coin_is_said() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		let stuck = received(0x33, y, 200_000, expiry_for(NOW - 3_600));
		let far = received(0x34, y, 300_000, expiry_for(NOW + 20 * 86_400));
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000)]), txs: vec![], ..Default::default() }));
		let w = wallet(info(Value::Null), &state, &[stuck.clone(), far.clone()]);
		let d = CoinDates::of(stuck.expiry).unwrap();
		assert!(d.exit_by <= NOW && d.home_from <= NOW);

		let v = needed(&w);
		assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(false), vec![]), "no rule speaks past the exit date: {}", v);
		assert_eq!(blocked(&v), vec![stuck.leaf_id.clone()], "{}", v);
		let b = &v["home_blocked"];
		assert_eq!(b["fee_assets"], json!([x.to_string()]), "{}", v);
		assert_eq!((b["coins"][0]["home_from"].as_u64(), b["coins"][0]["exit_by"].as_u64()),
			(Some(d.home_from as u64), Some(d.exit_by as u64)), "{}", v);
		assert!(b["why"].as_str().unwrap().contains("cannot come home until the wallet holds an on-chain coin in an asset the node \
			accepts for fees"), "{}", v);
		// What was there before is all there.
		for k in ["needed", "reasons", "rules", "received", "give_up", "kept_back"] {
			assert!(v.get(k).is_some(), "{} missing: {}", k, v);
		}

		let s = schedule(&w);
		assert_eq!(blocked(&s), vec![stuck.leaf_id.clone()], "{}", s);
		assert_eq!(s["due"], true, "{}", s);
		assert_eq!(s["why"], b["why"], "the schedule says why it is due: {}", s);

		// A fee coin of X on the chain at the wallet's first receive key.
		let script = p2wpkh(&w.keys.onchain(RECEIVE, 0).unwrap());
		state.lock().unwrap().txs.push(paying(x, 1_000_000, script));
		let v = needed(&w);
		assert_eq!(v["home_blocked"], Value::Null, "a fee coin held: {}", v);
		let s = schedule(&w);
		assert!(s.get("home_blocked").is_none() && s.get("why").is_none(), "a fee coin held: {}", s);

		// No fee coin, but the node takes the coin's own asset for fees.
		state.lock().unwrap().txs.clear();
		anew(&w);
		assert_eq!(needed(&w)["home_blocked"]["coins"].as_array().map(|c| c.len()), Some(1), "the fee coin gone again");
		state.lock().unwrap().rates = rates(&[(x, 100_000_000), (y, 100_000_000)]);
		let v = needed(&w);
		assert_eq!(v["home_blocked"], Value::Null, "the node takes the coin's asset for fees: {}", v);
		let s = schedule(&w);
		assert!(s.get("home_blocked").is_none(), "the node takes the coin's asset for fees: {}", s);
	}

	/// #736, from the coin's home date, before its exit date: `sync` takes
	/// the coin home from then on, so the schedule names it already, though
	/// the operator could still refresh it.
	#[test]
	fn the_schedule_names_a_blocked_coin_from_its_home_date() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		let soon = received(0x35, y, 200_000, expiry_for(NOW + HOME_FROM / 2));
		let before = received(0x36, y, 200_000, expiry_for(NOW + HOME_FROM + 3_600));
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000)]), txs: vec![], ..Default::default() }));
		let w = wallet(info(Value::Null), &state, &[soon.clone(), before.clone()]);
		let s = schedule(&w);
		assert_eq!(blocked(&s), vec![soon.leaf_id.clone()], "{}", s);
		assert_eq!(s["home_blocked"]["coins"][0]["state"], "live", "{}", s);
		assert!(s["why"].as_str().is_some_and(|w| w.contains("past its home date")), "{}", s);
	}

	/// The audit of #736: `home_blocked` is said beside `refresh_needed`'s
	/// rules, never in their way. A node that fails what only it reads (the
	/// wallet's coins on the chain, for a fee coin) leaves it `null`, and
	/// the rest of the answer stands; once the node answers again, the coin
	/// is named.
	#[test]
	fn a_node_failing_the_fee_coin_read_leaves_home_blocked_out() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		let stuck = received(0x39, y, 200_000, expiry_for(NOW - 3_600));
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000)]), fail: vec!["scantxoutset"], ..Default::default() }));
		let w = wallet(info(Value::Null), &state, std::slice::from_ref(&stuck));

		anew(&w);
		assert!(matches!(w.home_blocked(NOW), Err(super::super::Error::Node(_))), "the read itself fails: {:?}", w.home_blocked(NOW));
		let v = needed(&w);
		assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(false), vec![]), "{}", v);
		assert_eq!(v["received"], json!([stuck.leaf_id]), "{}", v);
		assert!(v.get("home_blocked").is_some_and(Value::is_null), "said null, not left out: {}", v);
		let s = schedule(&w);
		assert!(s.get("home_blocked").is_none() && s.get("why").is_none(), "{}", s);
		assert_eq!(s["due"], true, "the coin past its home date still holds the schedule: {}", s);

		state.lock().unwrap().fail.clear();
		assert_eq!(blocked(&needed(&w)), vec![stuck.leaf_id.clone()]);
		assert_eq!(blocked(&schedule(&w)), vec![stuck.leaf_id.clone()]);
	}

	/// The audit of #736: a leaf received over Lightning whose claim has had
	/// no co-signed answer is taken home by its claim from its claim's home
	/// date, whatever its own dates ([`Wallet::home`]). Days from its
	/// `home_from`, with no fee coin, it is named (`due: claim`, with
	/// `claim_home`) once that date comes, not before.
	#[test]
	fn a_claim_due_home_without_a_fee_coin_is_said() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		// Held as `receiving` while its claim is out.
		let mut leaf = received(0x3a, y, 200_000, expiry_for(NOW + 20 * 86_400));
		leaf.state = "receiving".into();
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000)]), ..Default::default() }));
		let w = wallet(info(Value::Null), &state, std::slice::from_ref(&leaf));
		let claim = |home_at: u32| {
			w.set_receive(&"ab".repeat(32), json!({"state": "claiming", "home_at": home_at, "nonce": hex(&leaf.owner_nonce)})).unwrap();
		};

		claim(NOW + 3_600);
		assert_eq!(needed(&w)["home_blocked"], Value::Null, "its claim's home date not come yet");
		assert!(schedule(&w).get("home_blocked").is_none(), "its claim's home date not come yet");

		claim(NOW - 60);
		let v = needed(&w);
		assert_eq!((v["needed"].as_bool(), rules(&v)), (Some(false), vec![]), "{}", v);
		assert_eq!(blocked(&v), vec![leaf.leaf_id.clone()], "{}", v);
		let c = &v["home_blocked"]["coins"][0];
		assert_eq!((c["due"].as_str(), c["claim_home"].as_u64()), (Some("claim"), Some((NOW - 60) as u64)), "{}", v);
		assert_eq!(c["home_from"].as_u64(), Some(CoinDates::of(leaf.expiry).unwrap().home_from as u64), "{}", v);
		let s = schedule(&w);
		assert_eq!(blocked(&s), vec![leaf.leaf_id.clone()], "{}", s);
		assert_eq!(s["exit_due"], true, "{}", s);

		// A fee coin of X on the chain: it comes home by its claim.
		state.lock().unwrap().txs.push(paying(x, 1_000_000, p2wpkh(&w.keys.onchain(RECEIVE, 0).unwrap())));
		assert_eq!(needed(&w)["home_blocked"], Value::Null, "a fee coin held");
	}

	/// An operator for `genesis` serving `info`, its record witnessed, that
	/// takes every participation but one giving up coin `taken`, which it
	/// refuses `in_use`: its address, and the coins each participation asked.
	fn operator_taking(info: Value, op_key: Keypair, genesis: elements::BlockHash, taken: String) -> (String, Arc<Mutex<Vec<Vec<String>>>>) {
		let asked: Arc<Mutex<Vec<Vec<String>>>> = Default::default();
		let seen = asked.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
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
				if reader.read_exact(&mut body).is_err() {
					continue;
				}
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let (status, out) = if first.contains("/v1/info") {
					("200 OK", info.clone())
				} else if first.contains("/v1/witness") {
					let nonce: [u8; 32] = super::super::chain::unhex(req["nonce"].as_str().unwrap_or("")).unwrap().try_into().unwrap();
					let digest = super::super::client::record_end_digest(&Chain::new(genesis), 0, &[0; 32], &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					("200 OK", json!({"end": {"entry": 0, "hash": hex(&[0; 32]), "signature": hex(sig.as_ref())}, "head": null, "hashes": [],
						"stopped": null}))
				} else if first.contains("/v1/submit_participation") {
					let mut gives: Vec<String> = req["inputs"].as_array().unwrap().iter()
						.map(|i| i["leaf_id"].as_str().unwrap().to_string()).collect();
					gives.sort();
					let refused = gives.contains(&taken);
					seen.lock().unwrap().push(gives);
					if refused {
						("422 Unprocessable Entity", json!({"error": {"code": "in_use", "message": format!("leaf {} is already given up", taken)}}))
					} else {
						("200 OK", json!({"state": "pending"}))
					}
				} else {
					("200 OK", json!({}))
				};
				let out = out.to_string();
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, out.len(), out);
			}
		});
		(url, asked)
	}

	/// arca #874: a refresh that names no coin leaves the coin held out as
	/// spent by another device of the wallet, which the operator refuses
	/// `in_use` with every coin beside it. Of three received coins of an
	/// asset, one of them held, `refresh_received` and `participate`
	/// (`refresh`) each refresh the two others and leave the held one live.
	/// Naming the held coin still asks for it.
	#[test]
	fn a_refresh_naming_no_coin_leaves_the_coin_held_as_spent_elsewhere() {
		use super::super::command;
		use super::super::pay::tests::{make_coin_at_depth_from, mock_pay_node};
		let _serial = super::super::chain::gap_serial();
		let op_key = Keypair::from_seckey_slice(&Secp256k1::new(), &[13; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let sender = super::super::keys::Keys::new("legal winner thank year wave sausage worth useful legal winner thank yellow", 0, 1).unwrap();
		let x = asset(23);
		let (_, genesis) = mock_pay_node(vec![], None);
		let coins: Vec<_> = [(100_000, 0x10), (90_000, 0x50), (80_000, 0x90)].into_iter()
			.map(|(value, seed)| make_coin_at_depth_from(&sender, &keys, &op_key, genesis, x, value, 1, seed)).collect();
		let ids: Vec<String> = coins.iter().map(|c| c.1.id.to_string()).collect();
		let held = ids[0].clone();
		let mut free = ids[1..].to_vec();
		free.sort();
		let info = json!({
			"genesis_hash": genesis.to_string(), "operator": op.to_string(), "signer_record": null, "depth_limit": 5,
			"assets": [{"asset": x.to_string(), "min_leaf": "1000", "fundable": "10000000"}],
			"fees": {"floors": [{"asset": x.to_string(), "floor_per_kvb": "1000"}], "margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0"},
			"participations": {"withdraw": true},
		});

		for cmd in ["refresh_received", "participate"] {
			let (node, _) = mock_pay_node(coins.iter().map(|c| c.2.clone()).collect(), Some((x, 100_000_000)));
			let (server, asked) = operator_taking(info.clone(), op_key, genesis, held.clone());
			let dir = std::env::temp_dir().join(format!("arca-speed-unit-{}-874-{}", std::process::id(), cmd));
			let _ = std::fs::remove_dir_all(&dir);
			std::fs::create_dir_all(&dir).unwrap();
			std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
			let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
			for (k, v) in [
				("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
				("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
				("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
				("spent_elsewhere", &json!({ held.clone(): NOW + 900 }).to_string()),
			] {
				store.set_meta(k, v).unwrap();
			}
			for (record, valid, tx, nonce) in &coins {
				let id = valid.id.to_string();
				store.put_nonce(nonce, &keys.leaf_xonly(nonce).unwrap().serialize(), "receive").unwrap();
				store.use_nonce(nonce, &id).unwrap();
				store.put_coin(&CoinRow {
					leaf_id: id, owner_nonce: *nonce, kind: "transfer".into(), asset: x.to_string(), value: valid.value,
					record: record.to_bytes().unwrap(), salt: valid.leaf.salt, state: "live".into(), note: String::new(),
					expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
				}).unwrap();
			}
			drop(store);
			let mut w = Wallet::open(&dir).unwrap();
			let state = |w: &Wallet, l: &str| w.store.coin(l).unwrap().unwrap().state;

			let v = if cmd == "refresh_received" {
				let v = command::run(&mut w, cmd, &json!({})).unwrap()["result"].clone();
				assert_eq!(v["left"].as_array().unwrap().iter().map(|l| l["leaf_id"].as_str().unwrap()).collect::<Vec<_>>(), [held.as_str()],
					"the held coin is left, said with why: {}", v);
				v
			} else {
				let q = command::run(&mut w, "quote", &json!({})).unwrap()["result"].clone();
				command::run(&mut w, cmd, &json!({"shown": q["coins"]})).unwrap()["result"].clone()
			};
			assert!(v["participations"].as_array().unwrap().iter().all(|p| p["error"].is_null()), "{}: {}", cmd, v);
			assert_eq!(*asked.lock().unwrap(), [free.clone()], "{}: the two others in one participation: {}", cmd, v);
			for l in &free {
				assert_eq!(state(&w, l), "given", "{}: {}", cmd, v);
			}
			assert_eq!(state(&w, &held), "live", "{}: {}", cmd, v);
			assert!(w.spent_elsewhere().unwrap().contains(&held), "{}: still held", cmd);

			// Named, it is asked for as before.
			let named = json!({"leaves": [held.clone()]});
			if cmd == "refresh_received" {
				assert!(command::run(&mut w, cmd, &named).is_err(), "the operator refuses it");
				assert_eq!(asked.lock().unwrap().last(), Some(&vec![held.clone()]));
			} else {
				let q = command::run(&mut w, "quote", &named).unwrap()["result"].clone();
				assert_eq!(q["coins"][0]["leaf_id"], held.as_str(), "{}", q);
			}
			drop(w);
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// The audit of #736: after a stop of the operator's signer, `sync` takes
	/// home every coin within three days of its exit date ([`HOME_WINDOW`],
	/// wider than [`HOME_FROM`]) and every coin with no date yet (a board in
	/// no block). With no fee coin, each is named (`due: stopped`), the
	/// undated one with `null` dates; one further from its exit date is not.
	/// `refresh_needed` refuses once the signer is stopped (nothing is
	/// refreshed then), so the schedule says it.
	#[test]
	fn after_a_stop_every_coin_due_home_without_a_fee_coin_is_said() {
		let _serial = super::super::chain::gap_serial();
		let (x, y) = (asset(0x11), asset(0x22));
		// Inside the stop's window, outside the usual one (and before its
		// refresh window, where no rule reads it).
		let near = received(0x3b, y, 200_000, expiry_for(NOW + HOME_WINDOW - 3_600));
		let undated = board(0x3c, x, 300_000, u32::MAX, "pending");
		let far = received(0x3d, y, 400_000, expiry_for(NOW + HOME_WINDOW + 3_600));
		let state = Arc::new(Mutex::new(Node { rates: rates(&[(x, 100_000_000)]), ..Default::default() }));
		let w = wallet(info(Value::Null), &state, &[near.clone(), undated.clone(), far.clone()]);
		let d = CoinDates::of(near.expiry).unwrap();
		assert!(d.home_from > NOW && d.refresh_from > NOW);

		let v = needed(&w);
		assert_eq!(v["home_blocked"], Value::Null, "nothing due home while the operator answers: {}", v);
		assert!(schedule(&w).get("home_blocked").is_none());

		w.store.set_meta(ROLLED_BACK, &json!({"at": 2, "why": "the signer's proof", "proven": true}).to_string()).unwrap();
		assert!(w.refresh_needed(Some(0)).is_err(), "nothing is refreshed after a stop");
		let s = schedule(&w);
		let mut named = blocked(&s);
		named.sort();
		assert_eq!(named, vec![near.leaf_id.clone(), undated.leaf_id.clone()], "{}", s);
		let of = |l: &str| s["home_blocked"]["coins"].as_array().unwrap().iter().find(|c| c["leaf_id"] == l).cloned().unwrap();
		assert_eq!(of(&near.leaf_id)["due"], "stopped", "{}", s);
		assert_eq!(of(&near.leaf_id)["exit_by"].as_u64(), Some(CoinDates::of(near.expiry).unwrap().exit_by as u64), "{}", s);
		let u = of(&undated.leaf_id);
		assert_eq!((u["due"].as_str(), u["kind"].as_str(), &u["home_from"], &u["exit_by"]), (Some("stopped"), Some("board"), &Value::Null,
			&Value::Null), "a board takes a fee coin, whatever its asset: {}", s);
		assert_eq!(s["due"], true, "{}", s);
	}
}
