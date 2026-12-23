//! The unilateral exit, from the coin's record alone, and `sync`.
//!
//! A coin goes on-chain without the operator: for a leaf of a tree, every
//! node from the batch output down by the owner's own unroll authorisations,
//! then the entry with the preimage; for a leaf of an accumulator batch, its
//! exit from the batch output where the last exit left it (followed from the
//! round through each exit's witness) by its one exit authorisation, then
//! the entry with the preimage; for a board, the owner's conversion; for
//! a coin a reassignment made, each coin it rests on, its checkpoint and the
//! reassignment, all from the pairs in the record. Then, once the exit delay
//! has run from the leaf's confirmation, the owner's claim to an on-chain
//! address of the wallet, one address for the exit however often it runs.
//!
//! The record says what the coin is; the chain says where its path is. Every
//! run starts from the lowest output of the path that is unspent in a block
//! or the mempool, matched by asset, value and script, never by transaction
//! id: a round that returned under another id after a rollback, a step
//! someone else published, or a board its owner converted is taken as the
//! chain holds it, and only what is still missing is built and broadcast.
//!
//! Each transaction pays its fee from what it carries for it (a node's
//! reserve, an entry's, a checkpoint's or reassignment's margin), in the
//! coin's asset, when the node accepts that asset for fees and the amount
//! covers the floor. Otherwise it takes an on-chain coin of the wallet's in
//! the fee asset the user names or, when none is named, in one the wallet
//! chooses among those the node takes for fees now: the asset moved first,
//! where the node takes it, and otherwise none preferred
//! ([`Wallet::choose_fee_asset`]); the reserve goes to the wallet's change.
//! An exit that needs a fee coin the wallet does not hold stops and says so:
//! that coin cannot come home until the wallet holds one. A step paid from
//! its own reserve pays the floor of it and leaves the rest to the wallet's
//! change, when the rest is worth spending: the output the wallet speeds
//! the step up from, by a child, should it wait in the mempool (`speed.rs`).
//!
//! The claim of a leaf received over Lightning races the operator's refund,
//! valid beside it from the leaf's timeout (D76). From its broadcast its fee
//! rises at every wake as the timeout nears ([`bid_share_ppm`]), up to the
//! leaf's whole value (less twice the dust its own output keeps); when the
//! node no longer accepts the leaf's asset it is paid from an on-chain coin of
//! an asset it accepts; and past the timeout any refund of the leaf in the
//! mempool is replaced by a claim that pays more, up to the leaf's whole
//! value. A stall longer than the claim's margin still opens both in one
//! block, and then the fee race decides; such claims are broadcast whatever
//! their fee rate.
//!
//! An exit asks nothing of the coin's expiry: past it, the wallet goes on
//! trying until the chain says the coin is gone, since the operator sweeps
//! a batch only once its token has waited the notice. A coin whose path a
//! transaction outside it has cut (the operator's sweep of the batch it
//! rests on), once that transaction is final, is lost, and shown so.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use elements::secp256k1_zkp::Keypair;
use elements::{AssetId, OutPoint, Script, Transaction, TxOut, Txid};
use serde_json::{json, Value};

use arca_covenant::accumulator::read_spend;
use arca_covenant::spend::{FeeSource, KeySpend};
use arca_covenant::{AccumulatorPolicy, CoinRecord, ExplicitOutput, HtlcDirection, UnrollTx, ValidAccumulatorLeaf, ValidCoin, ValidOrigin};

use super::chain::{hex, Search};
use super::keys::CHANGE;
use super::wallet::{sign, Home, Wallet};
use super::Error;

/// Where each output of a coin's path is now, from the chain's `locate`.
pub(crate) struct Here {
	pub(crate) outputs: Vec<TxOut>,
	pub(crate) at: Vec<Option<OutPoint>>,
}

impl Here {
	pub(crate) fn at(&self, o: &ExplicitOutput) -> Option<OutPoint> {
		let o = o.txout();
		self.outputs.iter().zip(&self.at).find(|(w, _)| **w == o).and_then(|(_, a)| *a)
	}

	/// Where `o` is: on the chain, or paid by a transaction of the exit
	/// built already. Two coins of one reassignment, or two leaves of one
	/// tree, share the steps above them, and each is built once.
	fn or_built(&self, txs: &[UnrollTx], o: &ExplicitOutput) -> Option<OutPoint> {
		self.at(o).or_else(|| {
			let o = o.txout();
			txs.iter().find_map(|u| u.tx.output.iter().position(|x| *x == o).map(|j| OutPoint::new(u.tx.txid(), j as u32)))
		})
	}
}

/// Where an accumulator batch's output is now, followed from the round
/// through each exit that spent it ([`Wallet::accumulator_now`]).
enum BatchNow {
	/// Unspent, on the chain, in the mempool or paid by a transaction the
	/// exit built already: the state it holds, where, and how much.
	At(AccumulatorPolicy, OutPoint, u64),
	/// Spent by a transaction that is no exit of it, the operator's sweep,
	/// when it held `state`.
	Swept(AccumulatorPolicy, OutPoint, Transaction),
	/// The last leaf's exit took all of it.
	Emptied,
	/// Nothing pays it: its round is in no block and not in the mempool.
	Missing,
}

/// How far a check of a coin's path reads the chain for the spends that
/// cut it ([`Wallet::swept`], [`Wallet::paid_elsewhere`]): the spenders
/// the path names where it stands now, read by their ids
/// ([`Wallet::named_spenders`]), without a block; and, for any other spend,
/// at most `blocks` blocks from where each search starts, to the tip
/// without it. A search that stops at `blocks`, below the tip, without its
/// answer says so (`short`), as [`super::chain::ChainSource::gone`] does
/// past [`super::chain::GONE_REACH`]: the check then finds no spend it did
/// not read.
struct Reach {
	blocks: Option<u64>,
	named: HashMap<OutPoint, (Transaction, Option<u64>)>,
	short: Cell<bool>,
}

impl Reach {
	/// Every search to the tip, nothing named.
	fn whole() -> Reach {
		Reach::named(HashMap::new())
	}

	/// Every search to the tip, with the spenders `named`.
	fn named(named: HashMap<OutPoint, (Transaction, Option<u64>)>) -> Reach {
		Reach { blocks: None, named, short: Cell::new(false) }
	}
}

/// What [`Wallet::final_cut`] found of a coin's path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Cut {
	/// A final spend that is no step of the path has cut it.
	pub(crate) cut: bool,
	/// A search for such a spend read the coin's exit window of blocks
	/// ([`exit_window_blocks`]) and stopped there, below the tip: a spend
	/// above them was not looked for.
	pub(crate) short: bool,
}

/// The blocks a search for a spend that cut `coin`'s path reads from where
/// it starts: the coin's exit window, the longest exit delay of the coin and
/// of every coin its record rests on, at [`super::chain::BLOCK_SECONDS`] a
/// block; [`super::chain::BATCH_MOST`] at least.
pub(crate) fn exit_window_blocks(coin: &ValidCoin) -> u64 {
	fn longest(c: &ValidCoin) -> u64 {
		let own = c.leaf.exit_delay.seconds();
		match &c.origin {
			ValidOrigin::Transfer { inputs, .. } => inputs.iter().map(|i| longest(&i.coin)).fold(own, u64::max),
			ValidOrigin::Fill { order, inputs, .. } => inputs.iter().map(|i| longest(&i.coin)).fold(own.max(longest(order)), u64::max),
			ValidOrigin::Leaf { .. } | ValidOrigin::Board { .. } | ValidOrigin::Accumulator { .. } => own,
		}
	}
	longest(coin).div_ceil(super::chain::BLOCK_SECONDS).max(super::chain::BATCH_MOST as u64)
}

/// Who pays the fees an output's own reserve cannot.
pub(crate) struct Payer {
	pub(crate) asset: Option<AssetId>,
	/// The asset the exit moves, from which the wallet chooses the fee asset
	/// when none is named; `None` where nothing is to be chosen.
	pub(crate) moved: Option<AssetId>,
	coin: Option<(OutPoint, TxOut, Keypair)>,
	change: Option<(Script, Keypair)>,
	/// Coins the exit has already taken.
	used: Vec<OutPoint>,
	/// The least fee the next transaction pays, in the asset it pays in: a
	/// replacement's, which outbids the transaction it replaces.
	min_fee: u64,
	/// Whether a step paid from its own reserve leaves the part of the
	/// reserve its fee does not take to the wallet's change, so that the
	/// wallet can speed the step up from that output should it wait in the
	/// mempool ([`Wallet::speed_up`]). The wallet's own exits do; a
	/// watchtower's and the operator's steps keep the reserve whole.
	pub(crate) anchor: bool,
	/// Whether every step must pay its fee from its own reserve: a step that
	/// cannot is refused rather than given a fee coin, which would change
	/// its txid. The endings a lock's watchtower holds are signed over the
	/// leaf such steps make ([`Wallet::lock_deposit`]).
	pub(crate) reserve_only: bool,
	/// The most the payer's fee coins pay, where something holds them to a
	/// ceiling: a watchtower's, which pays for coins that are not its own
	/// ([`Wallet::tower_pass`]). `None` for the wallet's own exits.
	pub(crate) ceiling: Option<Ceiling>,
}

/// A ceiling on what a payer's fee coins pay in fees, in atoms of the node's
/// reference unit ([`Wallet::fee_value`]), whatever asset each pays in. A
/// step whose own reserve pays its fee is no part of it.
pub(crate) struct Ceiling {
	/// What the fee coins may still pay.
	pub(crate) left: u64,
	/// Each transaction a fee coin paid for, and what its fee is worth.
	pub(crate) paid: Vec<(Txid, u64)>,
	/// Whether a step was refused a fee coin, its fee past what was left.
	pub(crate) refused: bool,
}

impl Ceiling {
	pub(crate) fn of(left: u64) -> Ceiling {
		Ceiling { left, paid: vec![], refused: false }
	}
}

impl Payer {
	/// A payer of fees in `asset`, when named.
	pub(crate) fn new(asset: Option<AssetId>) -> Payer {
		Payer { asset, moved: None, coin: None, change: None, used: vec![], min_fee: 0, anchor: false, reserve_only: false, ceiling: None }
	}

	/// Whether a step was refused a fee coin by the payer's ceiling.
	pub(crate) fn over_ceiling(&self) -> bool {
		self.ceiling.as_ref().is_some_and(|c| c.refused)
	}
}

fn txs_fee(tx: &Transaction) -> Vec<(AssetId, u64)> {
	tx.output.iter().filter(|o| o.is_fee()).filter_map(|o| Some((o.asset.explicit()?, o.value.explicit()?))).collect()
}

/// The node's dust threshold for the claim's own output, a P2WPKH script,
/// in atoms of the reference unit: 98 vbytes to spend and hold it at the
/// default dust rate of 3,000 a kvB. A claim that pays its fee from the leaf
/// keeps twice this in the leaf's asset, whatever its fee.
const CLAIM_DUST_REFERENCE: u64 = 294;

/// The vbytes a child adds to spend a P2WPKH output: an anchor whose value
/// pays less than this input's fee is not worth leaving.
pub(crate) const ANCHOR_INPUT_VSIZE: u64 = 68;

/// Change of the fee asset below this many atoms is not worth an output of a
/// child that speeds a transaction up: it goes to the child's fee.
pub(crate) const CHILD_DUST: u64 = 300;

/// D76: the share of a received leaf's value its claim pays in fees at
/// `now`, in millionths: from the claim's opening (`from`) to the leaf's
/// timeout, the square of the part of that time gone by (a quarter halfway,
/// nothing at the opening), and the whole value from the timeout on.
pub(crate) fn bid_share_ppm(from: u32, timeout: u32, now: u32) -> u64 {
	if now >= timeout {
		return 1_000_000;
	}
	if now <= from || timeout <= from {
		return 0;
	}
	let (gone, span) = ((now - from) as u128, (timeout - from) as u128);
	(gone * gone * 1_000_000 / (span * span)) as u64
}

/// The vsize a claim of `leaf` pays its own fee for: a plain leaf's exit is
/// about 220 vbytes; a landing leaf's landing, its script checking the
/// output, about 227, priced at 240; an `htlc-1` leaf's claim or refund, its
/// longer script and a received leaf's preimage in its witness, about 250,
/// priced at 300.
/// What a lock's ending alone on the chain weighs at most, in vbytes, into
/// one output with its reserve paying (CLAIM, with its preimage, is the
/// larger), for its fee.
pub(crate) const LOCK_ENDING_VSIZE: u64 = 300;

fn claim_vsize(leaf: &arca_covenant::LeafPolicy) -> u64 {
	if leaf.htlc.is_some() || leaf.lock.is_some() { 300 } else if leaf.landing.is_some() { 240 } else { 220 }
}

impl Wallet {
	/// Where the claim of `coin` pays: receive address `claim_index`, or, for
	/// a landing leaf of a supervised asset, its landing, P2WPKH of the
	/// wallet's landing key, the only output its exit can pay, where a freeze
	/// of the asset binds on the chain.
	pub(crate) fn claim_script(&self, coin: &ValidCoin, claim_index: u32) -> Result<Script, Error> {
		match coin.leaf.landing {
			Some(l) => Ok(l.script_pubkey()),
			None => self.keys.onchain_script(super::keys::RECEIVE, claim_index),
		}
	}

	pub(crate) fn change_key(&self) -> Result<(Script, Keypair), Error> {
		let i = self.store.take_index(CHANGE)?;
		let k = self.keys.onchain(CHANGE, i)?;
		Ok((super::keys::p2wpkh(&k), k))
	}

	/// Whether `tx`, as built, pays at least the node's floor in one asset the
	/// node accepts.
	pub(crate) fn pays_floor(&self, tx: &Transaction) -> Result<bool, Error> {
		let fees = txs_fee(tx);
		if fees.len() != 1 {
			return Ok(false);
		}
		let (asset, paid) = fees[0];
		match self.chain.floor_per_kvb(asset)? {
			Some(f) => Ok(paid >= (tx.vsize() as u64).saturating_mul(f).div_ceil(1000)),
			None => Ok(false),
		}
	}

	/// The next fee coin of the payer's asset.
	fn fee_coin(&self, payer: &mut Payer) -> Result<(OutPoint, TxOut, Keypair), Error> {
		if let Some(c) = payer.coin.clone() {
			return Ok(c);
		}
		let candidates = self.fee_candidates()?;
		let asset = match (payer.asset, payer.moved) {
			(Some(a), _) => a,
			(None, Some(moved)) => {
				let holdings = self.fee_holdings()?;
				// Prefer holdings whose largest unused coin actually covers the
				// estimated fee, so an insufficient dust coin of the moved asset
				// falls back to another accepted fee asset that can pay.
				let mut covering: Vec<super::wallet::FeeHolding> = Vec::new();
				for h in &holdings {
					let largest_unused = candidates.iter()
						.filter(|(op, o, _)| o.asset.explicit() == Some(h.asset) && !payer.used.contains(op))
						.map(|(_, o, _)| o.value.explicit().unwrap_or(0))
						.max()
						.unwrap_or(0);
					let est = self.fee_for(h.asset, 400)?.max(payer.min_fee);
					if largest_unused >= est {
						covering.push(super::wallet::FeeHolding { asset: h.asset, largest: largest_unused, per_kvb: h.per_kvb });
					}
				}
				let a = if !covering.is_empty() {
					self.choose_fee_asset(moved, &covering)?
				} else {
					self.choose_fee_asset(moved, &holdings)?
				};
				payer.asset = Some(a);
				a
			},
			(None, None) => return Err(Error::Refused("this exit needs a fee coin: the asset it moves is not accepted for fees by the \
				node, or its reserve does not cover the floor; name an accepted asset the wallet holds on-chain (--fee-asset)".into())),
		};
		self.fee_for(asset, 1)?;
		let c = candidates.into_iter()
			.filter(|(op, o, _)| o.asset.explicit() == Some(asset) && !payer.used.contains(op))
			.max_by_key(|(_, o, _)| o.value.explicit().unwrap_or(0))
			.ok_or_else(|| Error::Refused(format!("the wallet holds no on-chain coin of asset {} to pay the exit's fees with", asset)))?;
		Ok(c)
	}

	/// Builds one transaction of an exit: with the output's own reserve when
	/// that pays the floor, else with a fee coin, whose input it signs. A
	/// payer held to a ceiling ([`Ceiling`]) is refused the fee coin of a
	/// step whose fee is worth more than the ceiling leaves, and nothing of
	/// that step is built or signed; a step its reserve pays never is.
	pub(crate) fn with_fee(&self, payer: &mut Payer, build: &dyn Fn(&FeeSource) -> Result<UnrollTx, Error>) -> Result<UnrollTx, Error> {
		let u = build(&FeeSource::Reserve);
		if let Ok(u) = &u {
			if self.pays_floor(&u.tx)? {
				if payer.anchor {
					if let Some(a) = self.anchored(payer, u, build)? {
						return Ok(a);
					}
				}
				return Ok(u.clone());
			}
		}
		if payer.reserve_only {
			return Err(Error::Refused("a step of the path does not pay the node's floor from its own reserve".into()));
		}
		let (op, coin, key) = self.fee_coin(payer)?;
		let asset = payer.asset.expect("a fee coin has an asset");
		// Size the transaction and check any fee ceiling with a non-allocating
		// P2WPKH script first so a refused step does not consume a persistent
		// change index.
		let probe_change = match &payer.change {
			Some((s, _)) => s.clone(),
			None => super::keys::p2wpkh(&self.keys.onchain(super::keys::CHANGE, 0)?),
		};
		let mut fee = self.fee_for(asset, 400)?.max(payer.min_fee);
		loop {
			let src = FeeSource::Coin { outpoint: op, coin: coin.clone(), fee, change: probe_change.clone() };
			let mut u = build(&src)?;
			let i = u.tx.input.iter().position(|t| t.previous_output == op).expect("the fee coin is an input");
			let needed = self.fee_for(asset, Self::signed_vsize(&u.tx, &[i]))?;
			if needed > fee {
				fee = needed;
				continue;
			}
			let worth = match &mut payer.ceiling {
				Some(c) => {
					let worth = self.fee_value(asset, fee)?;
					if worth > c.left {
						c.refused = true;
						return Err(Error::Refused(format!("a step of the path takes a fee coin for a fee of {} of asset {}, worth {} atoms of \
							the node's reference unit, and its payer's coins may pay {} more", fee, asset, worth, c.left)));
					}
					c.left -= worth;
					Some(worth)
				},
				None => None,
			};
			let (change, change_key) = match &payer.change {
				Some(c) => c.clone(),
				None => {
					let allocated = self.change_key()?;
					payer.change = Some(allocated.clone());
					if allocated.0 != probe_change {
						let real_src = FeeSource::Coin { outpoint: op, coin: coin.clone(), fee, change: allocated.0.clone() };
						u = build(&real_src)?;
					}
					allocated
				},
			};
			let i = u.tx.input.iter().position(|t| t.previous_output == op).expect("the fee coin is an input");
			self.sign_p2wpkh(&mut u.tx, i, &coin, &key);
			payer.used.push(op);
			let txid = u.tx.txid();
			if let (Some(c), Some(worth)) = (&mut payer.ceiling, worth) {
				c.paid.push((txid, worth));
			}
			// The next step's fee coin: the largest output to the change in
			// the fee asset, the coin's own change. A margin of the same asset
			// goes to the change too, ahead of it, and is far smaller.
			payer.coin = u.tx.output.iter().enumerate()
				.filter(|(_, o)| o.script_pubkey == change && o.asset.explicit() == Some(asset))
				.max_by_key(|(_, o)| o.value.explicit().unwrap_or(0))
				.map(|(j, o)| (OutPoint::new(txid, j as u32), o.clone(), change_key));
			if let Some(c) = &payer.coin {
				self.change_in_flight.borrow_mut().push(c.clone());
			}
			return Ok(u);
		}
	}

	/// `u`, a step paid from its own reserve, built again to pay the node's
	/// floor (with the wallet's margin) of that reserve and leave the rest to
	/// the wallet's change: the output the wallet speeds the step up from
	/// should it wait in the mempool. `None` when the reserve leaves too
	/// little beside the fee to be worth spending (less than the fee of a
	/// child's input), or the step takes no split.
	fn anchored(&self, payer: &mut Payer, u: &UnrollTx, build: &dyn Fn(&FeeSource) -> Result<UnrollTx, Error>) -> Result<Option<UnrollTx>, Error> {
		let [(asset, margin)] = txs_fee(&u.tx)[..] else { return Ok(None) };
		// The change output adds about 45 vbytes.
		let fee = self.fee_for(asset, u.tx.vsize() as u64 + 45)?.max(payer.min_fee);
		if margin < fee.saturating_add(self.fee_for(asset, ANCHOR_INPUT_VSIZE)?) {
			return Ok(None);
		}
		if payer.change.is_none() {
			payer.change = Some(self.change_key()?);
		}
		let (change, _) = payer.change.clone().expect("set");
		match build(&FeeSource::Split { fee, change }) {
			Ok(a) if self.pays_floor(&a.tx)? => Ok(Some(a)),
			_ => Ok(None),
		}
	}

	/// A spend ending in the owner's key: built with the fee as `with_fee`
	/// chooses, signed by `key`.
	pub(crate) fn key_spend(&self, payer: &mut Payer, key: &Keypair, build: &dyn Fn(&FeeSource) -> Result<KeySpend, Error>) -> Result<UnrollTx, Error> {
		self.key_spend_with(payer, key, &[], build)
	}

	/// [`Self::key_spend`], its witness taking `after` past the signature: an
	/// `htlc-1` claim's preimage.
	pub(crate) fn key_spend_with(&self, payer: &mut Payer, key: &Keypair, after: &[Vec<u8>],
		build: &dyn Fn(&FeeSource) -> Result<KeySpend, Error>) -> Result<UnrollTx, Error>
	{
		let genesis = self.genesis.genesis_hash();
		self.with_fee(payer, &|f| {
			let ks = build(f)?;
			let sighash = ks.sighash(genesis).map_err(|e| Error::Refused(e.to_string()))?;
			let mut below = vec![sign(key, &sighash).as_ref().to_vec()];
			below.extend(after.iter().cloned());
			Ok(ks.finish(below))
		})
	}

	/// What a claim of `coin`'s leaf carries past its owner's signature: a
	/// leaf received over Lightning comes home by its owner's claim with the
	/// payment's preimage (which the operator then reads there).
	fn claim_witness(&self, coin: &ValidCoin, nonce: &[u8; 32]) -> Result<Vec<Vec<u8>>, Error> {
		// A lock comes home to its payee by CLAIM with the preimage, to its
		// payer by REFUND with nothing more.
		if let Some(p) = coin.leaf.lock_policy() {
			if self.keys.leaf_xonly(nonce)? == p.terms.refunder {
				return Ok(vec![]);
			}
			return Ok(vec![self.lock_preimage(&hex(&p.terms.payment_hash))?.to_vec()]);
		}
		Ok(match coin.leaf.htlc {
			Some(t) if t.direction == arca_covenant::HtlcDirection::Receive => vec![self.received_preimage(&t.payment_hash, nonce)?.to_vec()],
			_ => vec![],
		})
	}

	/// The owner's claim of `coin`'s leaf at `leaf_at` to `to`, signed by
	/// `key` and carrying `after`: the leaf's own value pays the claim's fee,
	/// at least `payer.min_fee`, unless a fee coin of `payer`'s does; the
	/// wallet never splits its own claim. An `htlc-1` leaf of a payment out
	/// of the tree comes home by its refund, after its timeout and its exit
	/// delay on the chain.
	pub(crate) fn claim_tx(&self, payer: &mut Payer, key: &Keypair, coin: &ValidCoin, leaf_at: OutPoint, to: &Script, after: &[Vec<u8>])
		-> Result<UnrollTx, Error>
	{
		let (asset, value, leaf) = (coin.asset, coin.value, coin.leaf);
		// A resting order's coin comes home by its landing, after the same
		// delay: the whole of it as SeqDEX's own order for the same terms,
		// which any taker fills on the chain, paying the order key's output;
		// a fee coin pays, as the landing keeps nothing for one.
		if let Some(o) = leaf.order_policy() {
			return self.with_fee(payer, &|f| o.landing_tx(leaf_at, value, f).map_err(|e| Error::Refused(e.to_string())));
		}
		let min_fee = payer.min_fee;
		let out_for = |f: &FeeSource| -> Result<ExplicitOutput, Error> {
			Ok(match f {
				FeeSource::Reserve | FeeSource::Split { .. } => {
					let fee = self.fee_for(asset, claim_vsize(&leaf))?.max(min_fee);
					if fee >= value {
						return Err(Error::Refused(format!("the leaf's {} atoms do not cover its own claim's fee", value)));
					}
					ExplicitOutput::new(asset, value - fee, to.clone())
				},
				FeeSource::Coin { .. } | FeeSource::Burning { .. } => ExplicitOutput::new(asset, value, to.clone()),
			})
		};
		// A lock: CLAIM by its payee (with the preimage, past its delay),
		// REFUND by its payer (from its timeout, past the payer's delay),
		// each signing the message its script builds over its outputs.
		if let Some(p) = leaf.lock_policy() {
			let refund = key.x_only_public_key().0 == p.terms.refunder;
			let preimage: Option<[u8; 32]> = after.first().and_then(|a| <[u8; 32]>::try_from(a.as_slice()).ok());
			if !refund && preimage.is_none() {
				return Err(Error::Refused("a lock's claim needs its preimage".into()));
			}
			return self.with_fee(payer, &|f| {
				let out = [out_for(f)?];
				let built = if refund {
					let m = p.refund_message(asset, value, &out).map_err(|e| Error::Refused(e.to_string()))?;
					p.refund_tx(leaf_at, asset, value, &out, f, &sign(key, &m.digest))
				} else {
					let m = p.claim_message(asset, value, &out).map_err(|e| Error::Refused(e.to_string()))?;
					p.claim_tx(leaf_at, asset, value, &out, f, &sign(key, &m.digest), &preimage.expect("checked"))
				};
				built.map_err(|e| Error::Refused(e.to_string()))
			});
		}
		self.key_spend_with(payer, key, after, &|f| {
			let out = out_for(f)?;
			match leaf.htlc {
				Some(t) if t.direction == arca_covenant::HtlcDirection::Send => leaf.refund_tx(leaf_at, asset, value, &[out], f),
				Some(_) => leaf.claim_tx(leaf_at, asset, value, &[out], f),
				_ => leaf.exit_tx(leaf_at, asset, value, &[out], f),
			}.map_err(|e| Error::Refused(e.to_string()))
		})
	}

	/// The asset a claim of `coin` pays its fee in now: the leaf's own when
	/// the node accepts it for fees, else the one named for the exit, else
	/// the one the wallet chooses among the accepted assets it holds on the
	/// chain ([`Self::choose_fee_asset`]).
	fn claim_fee_asset(&self, coin: &ValidCoin, named: Option<AssetId>) -> Result<AssetId, Error> {
		if self.chain.floor_per_kvb(coin.asset)?.is_some() {
			return Ok(coin.asset);
		}
		match named {
			Some(a) => Ok(a),
			None => self.choose_fee_asset(coin.asset, &self.fee_holdings()?),
		}
	}

	/// D76: what the claim of `coin`, a leaf received over Lightning, pays in
	/// fees now in `fee_asset`, at least, and the most it pays: from the
	/// claim's opening (`prior["claim_from"]`, else when it was first
	/// broadcast) a share of the leaf's value that grows as the leaf's
	/// timeout nears ([`bid_share_ppm`]), the whole value from the timeout
	/// on. Paid from the leaf itself, the whole value is the leaf's less what
	/// keeps its own output above the node's dust; paid from a coin of
	/// another asset, it is the leaf's value at the node's rates now, or at
	/// the rate the wallet kept when the node last accepted the leaf's asset
	/// (`prior["leaf_rate"]`). `None` for any other leaf, or one whose value
	/// the wallet cannot tell in `fee_asset`.
	fn claim_bid(&self, coin: &ValidCoin, prior: &Value, fee_asset: AssetId, now: u32) -> Result<Option<(u64, u64)>, Error> {
		let Some(t) = coin.leaf.htlc.filter(|t| t.direction == HtlcDirection::Receive) else { return Ok(None) };
		let timeout = t.timeout.to_consensus_u32();
		let from = prior["claim_from"].as_u64().or_else(|| prior["claimed_at"].as_u64()).map_or(now, |v| v.min(u32::MAX as u64) as u32);
		let rates = self.chain.fee_rates()?;
		let rate = |a: &AssetId| rates.get(a).copied().filter(|r| *r > 0);
		let fee_rate = rate(&fee_asset).ok_or_else(|| Self::not_accepted(fee_asset))? as u128;
		let max = if fee_asset == coin.asset {
			let keep = (2 * CLAIM_DUST_REFERENCE as u128 * 100_000_000).div_ceil(fee_rate).max(1);
			(coin.value as u128).saturating_sub(keep) as u64
		} else {
			let Some(leaf_rate) = rate(&coin.asset).or_else(|| prior["leaf_rate"].as_u64().filter(|r| *r > 0)) else { return Ok(None) };
			((coin.value as u128 * leaf_rate as u128 / fee_rate).min(u64::MAX as u128)) as u64
		};
		let bid = (max as u128 * bid_share_ppm(from, timeout, now) as u128 / 1_000_000) as u64;
		Ok(Some((bid, max)))
	}

	/// The least fee, in `asset`, a transaction of `size` vbytes pays to
	/// replace `old` in the node's mempool: what the node valued `old`'s fee
	/// at when it took it, in `asset` at its rate now (or what `old` paid in
	/// `asset`, if more), raised to `old`'s fee rate over the larger size,
	/// and the node's floor on `size` more, as the node asks of a
	/// replacement.
	fn outbid(&self, old: &Transaction, asset: AssetId, size: u64) -> Result<u64, Error> {
		let rate = self.chain.fee_rates()?.get(&asset).copied().filter(|r| *r > 0).ok_or_else(|| Self::not_accepted(asset))?;
		let floor = self.chain.floor_per_kvb(asset)?.ok_or_else(|| Self::not_accepted(asset))?;
		let paid = txs_fee(old).iter().filter(|(a, _)| *a == asset).map(|(_, v)| *v).sum::<u64>();
		let valued = self.chain.mempool_fee_value(&old.txid())?.unwrap_or(0);
		let old_now = ((valued as u128 * 100_000_000).div_ceil(rate as u128)).min(u64::MAX as u128) as u64;
		let old_fee = paid.max(old_now);
		let size = size.max(old.vsize() as u64);
		let by_rate = ((old_fee as u128 * size as u128).div_ceil(old.vsize().max(1) as u128)).min(u64::MAX as u128) as u64;
		Ok(by_rate.saturating_add(size.saturating_mul(floor).div_ceil(1000)).saturating_add(1))
	}

	/// D76: the leaf of `coin`, received over Lightning, whose output at
	/// `leaf_at` another transaction `other` spends in the mempool and in no
	/// block (the operator's refund, once the leaf's timeout has passed):
	/// replaced by the wallet's claim paying more, its bid now and at least
	/// what outbids `other`, up to the leaf's whole value. `None` for any
	/// other leaf, or a spend already in a block (a replacement cannot take
	/// it out: a rollback could, and the wallet tries again then).
	fn outbid_refund(&mut self, leaf_id: &str, coin: &ValidCoin, other: &Transaction, leaf_at: OutPoint, prior: &Value)
		-> Result<Option<Value>, Error>
	{
		if !coin.leaf.htlc.is_some_and(|t| t.direction == HtlcDirection::Receive) || self.chain.finality(&other.txid())?.in_chain() {
			return Ok(None);
		}
		let Some(claim_index) = prior["claim_index"].as_u64() else { return Ok(None) };
		let now = self.now()?.to_consensus_u32();
		let named = prior["fee_asset"].as_str().map(AssetId::from_str).transpose().map_err(|e| Error::Store(e.to_string()))?;
		let asset = self.claim_fee_asset(coin, named)?;
		let Some((bid, max)) = self.claim_bid(coin, prior, asset, now)? else { return Ok(None) };
		let need = self.outbid(other, asset, claim_vsize(&coin.leaf))?.max(bid);
		if need > max {
			return Err(Error::Refused(format!("coin {}'s output is spent in the mempool by {}, which is not the wallet's (the operator's \
				refund, the leaf's timeout past): outbidding it takes {} of asset {} in fees, more than the leaf's whole value ({}): a fee \
				race the wallet cannot win", leaf_id, other.txid(), need, asset, max)));
		}
		let row = self.store.coin(leaf_id)?.ok_or_else(|| Error::Store(format!("no coin {}", leaf_id)))?;
		let key = self.keys.leaf(&row.owner_nonce)?;
		let to = self.claim_script(coin, claim_index as u32)?;
		let after = self.claim_witness(coin, &row.owner_nonce)?;
		let mut payer = Payer { asset: Some(asset), moved: Some(coin.asset), coin: None, change: None, used: vec![], min_fee: need, anchor: false, reserve_only: false, ceiling: None };
		let new = self.claim_tx(&mut payer, &key, coin, leaf_at, &to, &after)?;
		let txid = self.chain.broadcast_any_fee(&new.tx).map_err(|e| Error::Refused(format!("coin {}'s output is spent in the mempool \
			by {}, which is not the wallet's; the node refused the claim that outbids it: {}", leaf_id, other.txid(), e)))?;
		let txs = self.store.exit(leaf_id)?.map(|e| e.1).unwrap_or_else(|| prior.to_string());
		self.store.set_exit(leaf_id, "claimed", &txs, Some(&txid.to_string()))?;
		let why = format!("claimed by {}, which replaced {} (not the wallet's, the operator's refund once the leaf's timeout passed) by \
			paying more in fees; the wallet replaces any refund again at every wake, up to the leaf's whole value, and follows the claim \
			until it is final", txid, other.txid());
		self.store.set_coin_state(leaf_id, "exiting", &why)?;
		Ok(Some(json!({"leaf_id": leaf_id, "state": "claimed", "claim": {"txid": txid.to_string(), "replaced": other.txid().to_string(),
			"fee": txs_fee(&new.tx).iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>()},
			"note": why})))
	}

	/// The wallet's own claim `old` of coin `leaf_id`'s leaf at `leaf_at`,
	/// to receive address `claim_index`, in the mempool and in no block:
	/// broadcast again, and replaced by one that pays more when it pays less
	/// than the node's floor now, or, for a leaf received over Lightning
	/// (D76), less than its bid now ([`Self::claim_bid`]): the share of the
	/// leaf's value the claim pays rises at every wake as the leaf's timeout
	/// nears, up to the whole value, and a claim paid in the leaf's asset
	/// once the node no longer accepts it is paid from a coin of an asset
	/// it accepts. The replacement outbids it as the node asks of a
	/// replacement ([`Self::outbid`]). Says what it did; `None` when the
	/// claim stands as it is.
	fn raise_claim(&mut self, leaf_id: &str, coin: &ValidCoin, old: &Transaction, leaf_at: OutPoint, prior: &Value, claim_index: u32)
		-> Result<Option<Value>, Error>
	{
		let now = self.now()?.to_consensus_u32();
		let named = prior["fee_asset"].as_str().map(AssetId::from_str).transpose().map_err(|e| Error::Store(e.to_string()))?;
		let paid = txs_fee(old);
		let asset = match self.claim_fee_asset(coin, named) {
			Ok(a) => a,
			Err(e) => {
				let _ = self.chain.broadcast_any_fee(old);
				if !self.pays_floor(old)? {
					self.store.refused(&format!("the claim of {}", leaf_id), &format!("its claim {} pays less than the node's floor now, \
						and no asset to pay a replacement in could be chosen: {}", old.txid(), e))?;
				}
				return Ok(None);
			},
		};
		let bid = self.claim_bid(coin, prior, asset, now)?;
		let pays = paid.iter().filter(|(a, _)| *a == asset).map(|(_, v)| *v).sum::<u64>();
		let short = match bid {
			Some((b, _)) => paid.len() != 1 || paid[0].0 != asset || pays < b,
			None => false,
		};
		if self.pays_floor(old)? && !short {
			// Broadcast again: a node that dropped it takes it back.
			let _ = self.chain.broadcast_any_fee(old);
			return Ok(None);
		}
		let row = self.store.coin(leaf_id)?.ok_or_else(|| Error::Store(format!("no coin {}", leaf_id)))?;
		let key = self.coin_key(&row.owner_nonce)?;
		let to = self.claim_script(coin, claim_index)?;
		let after = self.claim_witness(coin, &row.owner_nonce)?;
		let mut need = self.outbid(old, asset, claim_vsize(&coin.leaf))?;
		if let Some((b, max)) = bid {
			if need > max {
				let _ = self.chain.broadcast_any_fee(old);
				return Ok(None);
			}
			need = need.max(b);
		}
		let mut payer = Payer { asset: Some(asset), moved: Some(coin.asset), coin: None, change: None, used: vec![], min_fee: need, anchor: false, reserve_only: false, ceiling: None };
		let new = match self.claim_tx(&mut payer, &key, coin, leaf_at, &to, &after) {
			Ok(c) => c,
			Err(e) => {
				let _ = self.chain.broadcast_any_fee(old);
				self.store.refused(&format!("the claim of {}", leaf_id), &format!("its claim {} pays less than it should now, and no \
					replacement could be built: {}", old.txid(), e))?;
				return Ok(None);
			},
		};
		let reason = if short { "it paid less than its bid as the leaf's timeout nears" } else { "the node's floor rose above what it paid" };
		match self.chain.broadcast_any_fee(&new.tx) {
			Ok(txid) => {
				let txs = self.store.exit(leaf_id)?.map(|e| e.1).unwrap_or_else(|| prior.to_string());
				self.store.set_exit(leaf_id, "claimed", &txs, Some(&txid.to_string()))?;
				let why = format!("claimed by {}, which replaced {}: {}; the wallet follows the claim until it is final", txid, old.txid(),
					reason);
				self.store.set_coin_state(leaf_id, "exiting", &why)?;
				Ok(Some(json!({"leaf_id": leaf_id, "state": "claimed", "claim": {"txid": txid.to_string(), "replaced": old.txid().to_string(),
					"why": reason,
					"fee": txs_fee(&new.tx).iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>()}})))
			},
			Err(e) => {
				let _ = self.chain.broadcast_any_fee(old);
				self.store.refused(&format!("the claim of {}", leaf_id), &format!("its claim {} pays less than it should now ({}), and \
					the node refused its replacement {}: {}", old.txid(), reason, new.tx.txid(), e))?;
				Ok(None)
			},
		}
	}

	/// Every output on the way from the chain to `coin`'s leaf, the leaf's
	/// own last: for a leaf of a tree, the batch output, each node's and the
	/// entry's; for a leaf of an accumulator batch, the entry's (the batch
	/// output changes with each exit, and is followed through them apart);
	/// for a board, the board output; for a coin a reassignment made,
	/// those of each coin it spends, that coin's leaf and its checkpoint; for
	/// a coin a fill made, the order coin's path and its leaf, then the same
	/// for each taker's coin.
	pub(crate) fn path_outputs(coin: &ValidCoin, out: &mut Vec<TxOut>) {
		match &coin.origin {
			ValidOrigin::Leaf { valid, .. } => {
				out.extend(valid.branch.nodes.iter().map(|n| n.output().txout()));
				out.push(valid.branch.entry_output().txout());
			},
			ValidOrigin::Board { record, .. } => out.push(record.output().txout()),
			ValidOrigin::Accumulator { valid, .. } => out.push(valid.entry_output().txout()),
			ValidOrigin::Transfer { inputs, .. } => {
				for i in inputs {
					Self::path_outputs(&i.coin, out);
					out.push(i.checkpoint_output().txout());
				}
			},
			ValidOrigin::Fill { order, inputs, .. } => {
				Self::path_outputs(order, out);
				for i in inputs {
					Self::path_outputs(&i.coin, out);
					out.push(i.checkpoint_output().txout());
				}
			},
		}
		out.push(coin.output().txout());
	}

	/// Every transaction still needed to bring `coin` on-chain, in order, and
	/// where its leaf then is, starting from where the chain holds its path
	/// now (`here`, from [`Self::path_outputs`] and the chain's `locate`):
	/// the lowest output of the path that is unspent, so the plan follows
	/// whichever round now pays the batch output, a board's conversion, and
	/// every step someone else has already published; a step the plan has
	/// built already (a lineage reaching it twice) is not built again.
	pub(crate) fn bring(&self, coin: &ValidCoin, payer: &mut Payer, txs: &mut Vec<UnrollTx>, here: &Here) -> Result<OutPoint, Error> {
		if let Some(at) = here.or_built(txs, &coin.output()) {
			return Ok(at);
		}
		match &coin.origin {
			ValidOrigin::Accumulator { valid, preimage, auth } => {
				// The entry, once an exit paid it; else this leaf's exit from
				// the batch output where the last exit left it, by the
				// authorisation the wallet signed when it accepted the leaf
				// (it names no state, so it is good for whichever).
				let at = match here.or_built(txs, &valid.entry_output()) {
					Some(at) => at,
					None => {
						let (state, batch_at, held) = match self.accumulator_now(valid, txs, &Reach::whole())? {
							BatchNow::At(state, at, held) => (state, at, held),
							BatchNow::Swept(_, at, sp) => return Err(Error::Refused(format!("the accumulator batch of leaf {} at {} is spent by \
								{}, which is no exit of it: the operator's sweep, past its expiry and notice", coin.id, at, sp.txid()))),
							BatchNow::Emptied => return Err(Error::Refused(format!("every leaf has left the accumulator batch of leaf {}, and \
								its entry is spent", coin.id))),
							BatchNow::Missing => return Err(Error::Refused(format!("nothing pays the accumulator batch of leaf {}: its round \
								{} is in no block and not in the mempool", coin.id, valid.round_txid))),
						};
						if state.bitmap.is_left(valid.exit.slot) {
							return Err(Error::Refused(format!("leaf {} has left its accumulator batch, and its entry is spent, not by its \
								unlock into the leaf", coin.id)));
						}
						let u = self.with_fee(payer, &|f| valid.exit_tx(&state, batch_at, held, auth, f).map_err(|e| Error::Refused(e.to_string())))?;
						let at = OutPoint::new(u.tx.txid(), 0);
						txs.push(u);
						at
					},
				};
				let u = self.with_fee(payer, &|f| valid.entry_tx(at, preimage, f).map_err(|e| Error::Refused(e.to_string())))?;
				let leaf = OutPoint::new(u.tx.txid(), 0);
				txs.push(u);
				Ok(leaf)
			},
			ValidOrigin::Leaf { valid, preimage, auths } => {
				let b = &valid.branch;
				let n = b.nodes.len();
				let start = match here.or_built(txs, &b.entry_output()) {
					Some(at) => Some((n, at)),
					None => (0..n).rev().find_map(|i| here.or_built(txs, &b.nodes[i].output()).map(|at| (i, at))),
				};
				let (from, mut at) = start.ok_or_else(|| Error::Refused(format!("nothing of the path of leaf {} is unspent on the chain: \
					no transaction in a block or the mempool pays its batch output, a node below it or its entry unspent", coin.id)))?;
				for (node, auth) in b.nodes.iter().zip(auths).skip(from) {
					let u = self.with_fee(payer, &|f| node.unroll_tx(at, auth, f).map_err(|e| Error::Refused(e.to_string())))?;
					at = OutPoint::new(u.tx.txid(), node.index as u32);
					txs.push(u);
				}
				let u = self.with_fee(payer, &|f| b.entry_tx(at, preimage, f).map_err(|e| Error::Refused(e.to_string())))?;
				let leaf = OutPoint::new(u.tx.txid(), 0);
				txs.push(u);
				Ok(leaf)
			},
			ValidOrigin::Board { record, .. } => {
				// The owner's conversion of its own board into the leaf.
				let board = here.at(&record.output()).ok_or_else(|| Error::Refused(format!("the board of {} is spent, and not by its \
					conversion into the coin's leaf", coin.id)))?;
				let key = self.keys.leaf(&record.owner_nonce)?;
				if key.x_only_public_key().0 != record.owner {
					return Err(Error::Refused("a board in the record is not this wallet's to convert".into()));
				}
				let policy = record.policy();
				let u = self.key_spend(payer, &key, &|f| policy.conversion(board, f).map_err(|e| Error::Refused(e.to_string())))?;
				let leaf = OutPoint::new(u.tx.txid(), 0);
				txs.push(u);
				Ok(leaf)
			},
			ValidOrigin::Transfer { inputs, index, .. } => {
				let cps = self.checkpoints(inputs, payer, txs, here)?;
				let u = self.with_fee(payer, &|f| coin.reassignment_tx(&cps, f).map_err(|e| Error::Refused(e.to_string())))?;
				let leaf = OutPoint::new(u.tx.txid(), *index as u32);
				txs.push(u);
				Ok(leaf)
			},
			ValidOrigin::Fill { order, inputs, index, .. } => {
				// The order coin by its fill path, each taker's coin through
				// its checkpoint, then the fill.
				let order_at = self.bring(order, payer, txs, here)?;
				let cps = self.checkpoints(inputs, payer, txs, here)?;
				let u = self.with_fee(payer, &|f| coin.fill_tx(order_at, &cps, f).map_err(|e| Error::Refused(e.to_string())))?;
				let leaf = OutPoint::new(u.tx.txid(), *index as u32);
				txs.push(u);
				Ok(leaf)
			},
		}
	}

	/// Where `valid`'s accumulator batch output is now: followed from the
	/// round's batch output through each exit or release that spent it, read
	/// from its witness (every one publishes the state it spends), on the chain, in
	/// the mempool, or among `built`, the transactions an exit built already
	/// (two coins of one transfer can rest on one batch). An exit whose
	/// witness names another state than the one before it is refused.
	/// Each spend is looked for within `reach` ([`Self::spender_in`]): one
	/// past it leaves the batch [`BatchNow::Missing`].
	fn accumulator_now(&self, valid: &ValidAccumulatorLeaf, built: &[UnrollTx], reach: &Reach) -> Result<BatchNow, Error> {
		let mut at = OutPoint::new(valid.round_txid, valid.batch_vout);
		let mut state = valid.policy;
		let mut held = valid.total;
		let mut from = match self.chain.finality(&valid.round_txid)?.height() {
			Some(h) => h,
			None => self.chain.tip()?.height,
		};
		loop {
			let spent_here = built.iter().map(|u| &u.tx).find(|t| t.input.iter().any(|i| i.previous_output == at)).cloned();
			let sp = match spent_here {
				Some(t) => t,
				None if built.iter().any(|u| u.tx.txid() == at.txid) || self.chain.unspent(&at)? => {
					return Ok(BatchNow::At(state, at, held));
				},
				None => match self.spender_in(&at, from, reach)? {
					Some((t, h)) => {
						if let Some(h) = h {
							from = h;
						}
						t
					},
					None => return Ok(BatchNow::Missing),
				},
			};
			let k = sp.input.iter().position(|i| i.previous_output == at).expect("spends it");
			// An exit, or the operator's release of slots whose owners gave
			// them up (a batch without a sweep); anything else spending the
			// batch is its sweep.
			let Some(seen) = read_spend(&sp.input[k].witness.script_witness) else {
				return Ok(BatchNow::Swept(state, at, sp));
			};
			if seen.root() != state.root || seen.operator() != state.operator.serialize() || seen.bitmap() != state.bitmap {
				return Err(Error::Refused(format!("{} spends the accumulator batch at {} from another state than the one before it", sp.txid(), at)));
			}
			if seen.last() {
				return Ok(BatchNow::Emptied);
			}
			state = state.after_all(&seen.slots());
			let rest = 2 * k + 1;
			held = sp.output.get(rest).filter(|o| o.script_pubkey == state.script_pubkey()).and_then(|o| o.value.explicit())
				.ok_or_else(|| Error::Refused(format!("{} of the accumulator batch leaves no rest at its output {}", sp.txid(), rest)))?;
			at = OutPoint::new(sp.txid(), rest as u32);
		}
	}

	/// The checkpoint of each of `inputs` on the chain, building whatever is
	/// still missing of each coin's path and its checkpoint.
	fn checkpoints(&self, inputs: &[arca_covenant::ValidInput], payer: &mut Payer, txs: &mut Vec<UnrollTx>, here: &Here)
		-> Result<Vec<OutPoint>, Error>
	{
		let mut cps = vec![];
		for i in inputs {
			let cp = match here.or_built(txs, &i.checkpoint_output()) {
				Some(at) => at,
				None => {
					let u = match (i.coin.board(), here.or_built(txs, &i.coin.output())) {
						// A board not converted: its checkpoint spends the
						// board output itself.
						(Some((board, _)), None) if here.at(&board.output()).is_some() => {
							self.with_fee(payer, &|f| i.board_checkpoint_tx(f).map_err(|e| Error::Refused(e.to_string())))?
						},
						_ => {
							let at = self.bring(&i.coin, payer, txs, here)?;
							self.with_fee(payer, &|f| i.checkpoint_tx(at, f).map_err(|e| Error::Refused(e.to_string())))?
						},
					};
					let at = OutPoint::new(u.tx.txid(), 0);
					txs.push(u);
					at
				},
			};
			cps.push(cp);
		}
		Ok(cps)
	}

	/// Takes `leaf_id` on-chain from its record alone and claims it after the
	/// exit delay. Each call goes as far as the chain allows now, building
	/// what is still needed from where the chain holds the coin's path now;
	/// call again to go on. `fee_asset` pays whatever the coin's own reserves
	/// cannot, and is remembered for the exit's later steps. The claim goes to
	/// one address of the wallet's, chosen when the exit starts.
	pub fn exit(&mut self, leaf_id: &str, fee_asset: Option<AssetId>) -> Result<Value, Error> {
		self.exit_shown(leaf_id, fee_asset, None)
	}

	/// What a run of [`Self::exit`] of `leaf_id` would broadcast now, before
	/// anything is signed for the chain, broadcast or written: each
	/// transaction of the path still missing, its size and its fee (from its
	/// own reserve or from a fee coin of the wallet's, in `fee_asset` or the
	/// asset the wallet would choose), their fees by asset (`unroll`), and the
	/// claim's fee now (a quarter above the node's relay floor, as `fee_for` sets it), which the claim pays once the
	/// leaf is in a block and its exit delay has run. A program shows it,
	/// then runs the exit with the `unroll` it showed ([`Self::exit_shown`]).
	/// Refuses what the exit would refuse for the same reason.
	pub fn exit_quote(&mut self, leaf_id: &str, fee_asset: Option<AssetId>) -> Result<Value, Error> {
		let row = self.store.coin(leaf_id)?.ok_or_else(|| Error::Refused(format!("no coin {}", leaf_id)))?;
		if !matches!(row.state.as_str(), "live" | "pending" | "exiting" | "offered" | "given" | "forfeited" | "sending" | "paying" | "receiving" | super::lock::LOCK_IN | super::lock::LOCK_OUT
			| super::round::HANDED) {
			return Err(Error::Refused(format!("coin {} is {}: there is nothing of the wallet's to exit", leaf_id, row.state)));
		}
		if self.channel_worth(&row)?.is_some() {
			return Err(Error::Refused(format!("coin {} is a channel leaf: it closes on the chain by its own steps (channel_exit), whose fees \
				come from a coin of the wallet's, each step priced as it is taken", leaf_id)));
		}
		// An exit whose claim is out has nothing left to pay: `exit` follows
		// the claim until it is final.
		if let Some((state, _, Some(claim))) = self.store.exit(leaf_id)? {
			if state == "claimed" {
				return Ok(json!({
					"leaf_id": leaf_id, "asset": row.asset, "value": row.value.to_string(), "state": "claimed",
					"claim": {"txid": claim}, "steps": [], "unroll": {},
					"note": "the exit's claim is out: nothing is left to pay, and the exit follows the claim until it is final",
				}));
			}
		}
		let record = Self::record_of(&row)?;
		let now = self.now()?;
		let policy = self.followed_policy(row.expiry, now);
		let txs = self.accepted_bases(&record)?;
		let coin = self.resolve(&record, &txs, &policy).map_err(|e| Error::Refused(e.to_string()))?;
		let key = self.coin_key(&row.owner_nonce)?;
		let prior: Value = match self.store.exit(leaf_id)? {
			Some((_, j, _)) => serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?,
			None => json!({}),
		};
		let fee_asset = match fee_asset {
			Some(a) => Some(a),
			None => prior["fee_asset"].as_str().map(AssetId::from_str).transpose().map_err(|e| Error::Store(e.to_string()))?,
		};
		// No change index is taken for a quote: the change script's size is
		// that of every P2WPKH change.
		let dummy = self.keys.onchain(CHANGE, 0)?;
		let mut payer = Payer { asset: fee_asset, moved: Some(coin.asset), coin: None,
			change: Some((super::keys::p2wpkh(&dummy), dummy)), used: vec![], min_fee: 0, anchor: true, reserve_only: false, ceiling: None };
		let mut path = vec![];
		Self::path_outputs(&coin, &mut path);
		let here = Here { outputs: path.clone(), at: self.chain.locate(&path)? };
		let in_flight = self.change_in_flight.borrow().len();
		let mut built = vec![];
		let planned = self.bring(&coin, &mut payer, &mut built, &here);
		let leaf_at = match planned {
			Ok(at) => at,
			Err(e) => {
				self.change_in_flight.borrow_mut().truncate(in_flight);
				return Err(e);
			},
		};
		let steps: Vec<Value> = built.iter().map(|u| {
			let by_coin = u.tx.input.iter().any(|i| payer.used.contains(&i.previous_output));
			json!({"vsize": u.tx.vsize(), "fee": txs_fee(&u.tx).iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()}))
				.collect::<Vec<_>>(), "paid_by": if by_coin { "a fee coin of the wallet's" } else { "its own reserve" }})
		}).collect();
		let unroll = Self::fees_by_asset(&built);
		// The claim as it would be built now (a receive leaf's preimage is
		// 32 bytes, whatever it is).
		let (asset, value, leaf) = (coin.asset, coin.value, coin.leaf);
		let to = Script::from(vec![0u8; 22]);
		let after = match (leaf.htlc, leaf.lock_policy()) {
			(Some(t), _) if t.direction == arca_covenant::HtlcDirection::Receive => vec![vec![0u8; 32]],
			(_, Some(p)) if key.x_only_public_key().0 != p.terms.refunder => vec![vec![0u8; 32]],
			_ => vec![],
		};
		// The claim pays to the wallet already: it needs no anchor.
		payer.anchor = false;
		let claim = self.claim_tx(&mut payer, &key, &coin, leaf_at, &to, &after);
		self.change_in_flight.borrow_mut().truncate(in_flight);
		let claim = match claim {
			Ok(c) => json!({"vsize": c.tx.vsize(), "fee": txs_fee(&c.tx).iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()}))
				.collect::<Vec<_>>(), "pays": c.tx.output[0].value.explicit().map(|v| v.to_string())}),
			Err(e) => json!({"error": e.to_string()}),
		};
		Ok(json!({
			"leaf_id": leaf_id, "asset": asset.to_string(), "value": value.to_string(),
			"fee_asset": payer.asset.map(|a| a.to_string()), "steps": steps, "unroll": unroll, "claim": claim,
			"exit_delay_seconds": leaf.exit_delay.seconds(),
			"note": "the fees now, a quarter above the node's relay floor, each in its asset's own atoms; the unroll is broadcast only on the fees shown, \
				and the claim pays the fee of that moment when it is made, once the leaf is in a block and its exit delay has run",
		}))
	}

	/// Every fee the transactions pay, by asset: `{asset: atoms}`.
	fn fees_by_asset(built: &[UnrollTx]) -> Value {
		let mut by: std::collections::BTreeMap<String, u64> = Default::default();
		for u in built {
			for (a, v) in txs_fee(&u.tx) {
				*by.entry(a.to_string()).or_default() += v;
			}
		}
		Value::Object(by.into_iter().map(|(a, v)| (a, json!(v.to_string()))).collect())
	}

	/// [`Self::exit`], broadcasting the path's transactions only when their
	/// fees by asset are `shown` (an [`Self::exit_quote`]'s `unroll`), when
	/// given; else a refusal naming the fees now, before anything is
	/// broadcast or the coin's state changed.
	pub fn exit_shown(&mut self, leaf_id: &str, fee_asset: Option<AssetId>, shown: Option<&Value>) -> Result<Value, Error> {
		let row = self.store.coin(leaf_id)?.ok_or_else(|| Error::Refused(format!("no coin {}", leaf_id)))?;
		// A coin the wallet gave into a swap or a fill that can never
		// complete comes home by its checkpoint's own exit
		// ([`Self::return_given`]).
		if let Some((_, j, _)) = self.store.exit(leaf_id)? {
			let v: Value = serde_json::from_str(&j).unwrap_or(Value::Null);
			if v["via"].is_string() {
				return self.return_by_checkpoint(leaf_id, &row, &v, fee_asset);
			}
		}
		// A coin handed over to a participation or a transfer is the wallet's
		// until the chain shows otherwise: one taken by a round or a
		// co-signed spend is `spent`, and is not exited.
		if !matches!(row.state.as_str(), "live" | "pending" | "exiting" | "offered" | "given" | "forfeited" | "sending" | "paying" | "receiving" | super::lock::LOCK_IN | super::lock::LOCK_OUT
			| super::round::HANDED) {
			return Err(Error::Refused(format!("coin {} is {}: there is nothing of the wallet's to exit", leaf_id, row.state)));
		}
		// A channel leaf closes on the chain by its own steps: its latest
		// state published, its settle, its credit claimed.
		if self.channel_worth(&row)?.is_some() {
			return self.channel_exit(leaf_id, fee_asset);
		}
		// A leaf received under a hash the wallet did not make is claimed only
		// with that hash's preimage: before the wallet holds it, an exit
		// would bring the leaf to the chain with nothing to claim it by.
		if row.state != "exiting" && self.awaiting_preimage()?.contains(leaf_id) {
			return Err(Error::Refused(format!("coin {} is a leaf received under a payment hash the wallet did not make, claimed only with \
				that hash's preimage, which the wallet does not hold yet: nothing is broadcast; it can be exited once the preimage is in \
				hand", leaf_id)));
		}
		let record = Self::record_of(&row)?;
		let now = self.now()?;
		// An exit asks nothing of the expiry: it is what a wallet does when
		// time runs short, and past the expiry it goes on until the chain says
		// the coin is gone (a batch is swept only once its token has waited
		// its notice). The coin is the one the wallet accepted, checked as of
		// its expiry once that has passed; where its path is now is the
		// chain's.
		let policy = self.followed_policy(row.expiry, now);
		let txs = self.accepted_bases(&record)?;
		let coin = self.resolve(&record, &txs, &policy).map_err(|e| Error::Refused(e.to_string()))?;
		let key = self.coin_key(&row.owner_nonce)?;
		let prior: Value = match self.store.exit(leaf_id)? {
			Some((_, j, _)) => serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?,
			None => json!({}),
		};
		let fee_asset = match fee_asset {
			Some(a) => Some(a),
			None => prior["fee_asset"].as_str().map(AssetId::from_str).transpose().map_err(|e| Error::Store(e.to_string()))?,
		};
		let mut payer = Payer { asset: fee_asset, moved: Some(coin.asset), coin: None, change: None, used: vec![], min_fee: 0, anchor: true, reserve_only: false, ceiling: None };
		let mut path = vec![];
		Self::path_outputs(&coin, &mut path);
		let here = Here { outputs: path.clone(), at: self.chain.locate(&path)? };
		let mut built = vec![];
		let leaf_at = match self.bring(&coin, &mut payer, &mut built, &here) {
			Ok(at) => at,
			Err(e) => {
				// The spenders the path names where it stands now (a board's
				// conversion, from the leaf it pays), read by their ids: no
				// block is searched for those below.
				let reach = Reach::named(self.named_spenders(&here.outputs, &here.at, &coin.roots())?);
				// Nothing of the path is left unspent: someone else spent the coin.
				if here.at.iter().all(Option::is_none) {
					if let Some(v) = self.taken(leaf_id, &coin, &prior)? {
						return Ok(v);
					}
					// A transaction outside its path took a batch output it
					// rests on: the operator's sweep, past the batch's expiry and
					// notice. Once that is final the coin is gone.
					if let Some((why, by)) = self.swept_in(&coin, &reach)? {
						self.store.refused(&format!("exit of {}", leaf_id), &why)?;
						if self.chain.finality(&by)?.is_final() {
							self.store.set_coin_state(leaf_id, "lost", &format!("lost: {}; that spend is final", why))?;
							return Ok(json!({"leaf_id": leaf_id, "state": "lost", "spent_by": by.to_string(), "note": why}));
						}
						self.store.set_coin_state(leaf_id, &row.state, &format!("{}; that spend is not final yet", why))?;
						return Err(Error::Refused(why));
					}
				}
				// The path is cut: say where, when another spend cut it. Once
				// that spend is final the coin is lost, and shown so.
				return Err(match self.paid_elsewhere_in(&coin, &reach)? {
					Some((why, by)) => {
						// The trade that made this coin may be dead: a coin of
						// the wallet's own given into it comes home by its
						// checkpoint's exit.
						let back = self.return_given(&coin, leaf_id).unwrap_or_else(|e| {
							let _ = self.store.refused(&format!("return of the coins given for {}", leaf_id), &e.to_string());
							vec![]
						});
						let returning = self.returning_given(&coin)?;
						let why = if !back.is_empty() {
							format!("{}; the trade that made it can never complete, and the wallet's coin(s) {} given into it come home by \
								their checkpoint's own exit after its delay", why, back.join(", "))
						} else if !returning.is_empty() {
							format!("the trade that made it was undone: the wallet's coin(s) {} given into it come home by their checkpoint's own \
								exit, so this coin never reaches the chain", returning.join(", "))
						} else {
							why
						};
						self.store.refused(&format!("exit of {}", leaf_id), &why)?;
						if !back.is_empty() || !returning.is_empty() {
							// Out of the balance while what the wallet gave comes
							// home ([`Self::undo_made_by`] marked it already).
							self.store.set_coin_state(leaf_id, "lost", &why)?;
						} else if self.chain.finality(&by)?.is_final() {
							self.store.set_coin_state(leaf_id, "lost", &format!("lost: {}; that spend is final", why))?;
						} else {
							self.store.set_coin_state(leaf_id, &row.state, &format!("{}; that spend is not final yet", why))?;
						}
						Error::Refused(why)
					},
					None => e,
				});
			},
		};
		if let Some(shown) = shown {
			let now = Self::fees_by_asset(&built);
			if now != *shown {
				return Err(Error::Refused(format!("the exit's fees changed since they were shown; they are now {}", now)));
			}
		}
		self.let_go(leaf_id, &row.state)?;
		// One claim address for the exit, however many times it is run.
		let claim_index = match prior["claim_index"].as_u64() {
			Some(i) => i as u32,
			None => self.store.take_index(super::keys::RECEIVE)?,
		};
		let plan: Vec<Transaction> = built.into_iter().map(|u| u.tx).collect();
		// The fee asset named, or chosen while the plan was built, for the
		// exit's later steps.
		// What the claim's bid counts from (D76), kept across runs: when the
		// claim opens, when it was first broadcast, and the leaf's rate when
		// the node last accepted its asset.
		let mut kept: Vec<(&str, Value)> = ["claim_from", "claimed_at", "leaf_rate", super::tower::KEPT_SAFE, super::speed::SEEN,
			super::speed::RAISES, super::speed::RAISED_AT, super::speed::STEPS].iter()
			.filter(|k| !prior[**k].is_null()).map(|k| (*k, prior[*k].clone())).collect();
		// A coin whose leaf someone else brought on the chain before the
		// wallet started any exit of it (a watchtower, or the operator, once
		// its batch was released while the wallet was away): kept safe, and
		// boarded back once its claim is final ([`Wallet::progress_reboards`]).
		if prior.as_object().is_none_or(|o| o.is_empty()) && plan.is_empty() && coin.board().is_none() {
			kept.push((super::tower::KEPT_SAFE, json!(true)));
		}
		let received = coin.leaf.htlc.is_some_and(|t| t.direction == HtlcDirection::Receive);
		let record_exit = |state: &str, fee_asset: Option<AssetId>, s: &Wallet| -> Result<(), Error> {
			let mut v = json!({"txs": plan.iter().map(|t| hex(&elements::encode::serialize(t))).collect::<Vec<_>>(), "leaf": leaf_at.to_string(),
				"fee_asset": fee_asset.map(|a| a.to_string()), "claim_index": claim_index});
			for (k, x) in &kept {
				v[*k] = x.clone();
			}
			// Every step the exit has broadcast, across its runs: what a speed-up watches.
			let mut steps = v[super::speed::STEPS].as_array().cloned().unwrap_or_default();
			for t in &plan {
				let id = json!(t.txid().to_string());
				if !steps.contains(&id) {
					steps.push(id);
				}
			}
			v[super::speed::STEPS] = Value::Array(steps);
			if received {
				if let Some(r) = s.chain.fee_rates()?.get(&coin.asset).copied().filter(|r| *r > 0) {
					v["leaf_rate"] = json!(r);
				}
			}
			s.store.set_exit(leaf_id, state, &v.to_string(), None)
		};
		record_exit("unrolling", payer.asset, self)?;
		if row.state != "exiting" {
			self.store.set_coin_state(leaf_id, "exiting", "its exit has started")?;
		}
		let mut steps = vec![];
		for t in &plan {
			match self.chain.broadcast(t) {
				Ok(txid) => steps.push(json!({"txid": txid.to_string(), "vsize": t.vsize(), "fee": txs_fee(t).iter()
					.map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>()})),
				Err(e) => {
					self.store.refused(&format!("exit of {}", leaf_id), &e.to_string())?;
					return Ok(json!({"leaf_id": leaf_id, "state": "unrolling", "broadcast": steps, "error": e.to_string()}));
				},
			}
		}
		// The claim, once the leaf is in a block and its delay has run.
		let leaf_f = self.chain.finality(&leaf_at.txid)?;
		if !leaf_f.in_chain() {
			return Ok(json!({"leaf_id": leaf_id, "state": "unrolling", "broadcast": steps, "leaf": leaf_at.to_string(),
				"next": "the leaf's transaction is not in a block yet; run exit again once it is"}));
		}
		let to = self.claim_script(&coin, claim_index)?;
		let leaf = coin.leaf;
		// A received leaf whose preimage is not in hand yet waits on the chain
		// for it; the claim goes out once it is.
		let after = match self.claim_witness(&coin, &row.owner_nonce) {
			Ok(a) => a,
			Err(e) => return Ok(json!({"leaf_id": leaf_id, "state": "waiting", "broadcast": steps, "leaf": leaf_at.to_string(),
				"error": e.to_string()})),
		};
		// D76: a leaf received over Lightning: its claim pays its bid now,
		// which rises as the leaf's timeout nears.
		if received {
			let exit_now: Value = self.store.exit(leaf_id)?.and_then(|e| serde_json::from_str(&e.1).ok()).unwrap_or(Value::Null);
			if let Ok(asset) = self.claim_fee_asset(&coin, payer.asset) {
				if let Some((bid, _)) = self.claim_bid(&coin, &exit_now, asset, now.to_consensus_u32())? {
					payer.asset = Some(asset);
					payer.min_fee = payer.min_fee.max(bid);
				}
			}
		}
		payer.anchor = false;
		let claim = self.claim_tx(&mut payer, &key, &coin, leaf_at, &to, &after);
		let claim = match claim {
			Ok(c) => c,
			Err(e) => return Ok(json!({"leaf_id": leaf_id, "state": "waiting", "broadcast": steps, "error": e.to_string()})),
		};
		match self.chain.broadcast_any_fee(&claim.tx) {
			Ok(txid) => {
				// The coin is exited once the claim is final; until then the
				// wallet follows it, and builds it again should it leave the
				// chain and the mempool.
				let txs = self.store.exit(leaf_id)?.expect("set").1;
				let txs = match serde_json::from_str::<Value>(&txs) {
					Ok(mut v) if v["claimed_at"].is_null() => {
						v["claimed_at"] = json!(now.to_consensus_u32());
						v.to_string()
					},
					_ => txs,
				};
				self.store.set_exit(leaf_id, "claimed", &txs, Some(&txid.to_string()))?;
				self.store.set_coin_state(leaf_id, "exiting", &format!("claimed by {}; the wallet follows the claim until it is final", txid))?;
				Ok(json!({"leaf_id": leaf_id, "state": "claimed", "broadcast": steps, "claim": {"txid": txid.to_string(),
					"vsize": claim.tx.vsize(), "pays": claim.tx.output[0].value.explicit().map(|v| v.to_string()),
					"to": self.chain.address(&to)?}}))
			},
			Err(e) if e.to_string().contains("non-BIP68-final") || e.to_string().contains("non-final") => {
				record_exit("waiting", payer.asset, self)?;
				// When the claim's delay ends, from the leaf's block, for the
				// schedule (`claim_from`); a refund of a payment out of the tree
				// waits for its timeout too.
				if let Some(h) = leaf_f.height() {
					if let Some(mtp) = self.chain.median_time_at(h)? {
						let mut from = mtp as u64 + leaf.exit_delay.seconds();
						if let Some(t) = leaf.htlc.filter(|t| t.direction == arca_covenant::HtlcDirection::Send) {
							from = from.max(t.timeout.to_consensus_u32() as u64);
						}
						// A lock's payer refunds from its timeout and its own delay.
						if let Some(p) = leaf.lock_policy().filter(|p| key.x_only_public_key().0 == p.terms.refunder) {
							from = (mtp as u64 + p.terms.refund_delay.seconds()).max(p.terms.timeout.to_consensus_u32() as u64);
						}
						if let Some((st, j, c)) = self.store.exit(leaf_id)? {
							let mut v: Value = serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?;
							v["claim_from"] = json!(from);
							self.store.set_exit(leaf_id, &st, &v.to_string(), c.as_deref())?;
						}
					}
				}
				Ok(json!({"leaf_id": leaf_id, "state": "waiting", "broadcast": steps,
					"next": match leaf.lock_policy().filter(|p| key.x_only_public_key().0 == p.terms.refunder) {
						Some(p) => format!("the lock's refund opens at its timeout (median time {}) and {} s after the leaf's confirmation, \
							whichever is later; the node refused it before: {}", p.terms.timeout.to_consensus_u32(), p.terms.refund_delay.seconds(), e),
						None => format!("the exit delay of {} s runs from the leaf's confirmation; the node refused the claim before it: {}",
							leaf.exit_delay.seconds(), e),
					}}))
			},
			Err(e) => Ok(json!({"leaf_id": leaf_id, "state": "waiting", "broadcast": steps, "error": e.to_string()})),
		}
	}

	/// What a coin handed over gives up when its exit starts: a coin given
	/// to a participation withdraws the wallet from it (it signs no forfeit
	/// for it from then on), and one in a transfer request the server never
	/// answered abandons the request (it is not posted again). A forfeit
	/// already signed stays watched.
	fn let_go(&mut self, leaf_id: &str, state: &str) -> Result<(), Error> {
		match state {
			"given" => {
				for (pid, _, given, _, pstate, _, _) in self.store.participations_in(&["submitting", "pending", "issued"])? {
					if matches!(pstate.as_str(), "submitting" | "pending" | "issued") && given.contains(&format!("\"{}\"", leaf_id)) {
						self.store.delete_meta(&super::round::round_refused_key(&pid))?;
						self.store.set_participation(&pid, "withdrawn", None, None)?;
					}
				}
			},
			"sending" => {
				for (id, _, inputs) in self.store.transfers_in("requested")? {
					if inputs.contains(&format!("\"{}\"", leaf_id)) {
						self.store.set_transfer(id, "abandoned", &format!("the wallet exits coin {}", leaf_id))?;
					}
				}
			},
			_ => {},
		}
		Ok(())
	}

	/// Who spent `coin`, when nothing of its path is left unspent: its leaf or
	/// board, found on the chain, and the transaction that spends it. The
	/// operator's forfeit of it puts the coin back under that forfeit, which
	/// the wallet follows on the chain; its co-signed checkpoint means the
	/// transfer it was sent in stands; the wallet's own claim means it is
	/// exited. `None` when the coin's leaf is not on the chain at all.
	fn taken(&mut self, leaf_id: &str, coin: &ValidCoin, prior: &Value) -> Result<Option<Value>, Error> {
		let from = self.store.meta("birthday")?.and_then(|b| b.parse::<u64>().ok()).unwrap_or(0).saturating_sub(1000);
		let mut spots: Vec<OutPoint> = prior["leaf"].as_str().and_then(|l| OutPoint::from_str(l).ok()).into_iter().collect();
		if let Some((_, board)) = coin.board() {
			spots.push(board);
		}
		if spots.is_empty() {
			if let Some((tx, _)) = self.chain.find_payment(&coin.output().txout(), from)? {
				let vout = tx.output.iter().position(|o| *o == coin.output().txout()).expect("pays it") as u32;
				spots.push(OutPoint::new(tx.txid(), vout));
			}
		}
		for at in spots {
			if self.chain.unspent(&at)? {
				continue;
			}
			let h = self.chain.finality(&at.txid)?.height().unwrap_or(from);
			let Some((sp, _)) = self.chain.spender(&at, h)? else { continue };
			let txid = sp.txid().to_string();
			let row = self.store.coin(leaf_id)?.ok_or_else(|| Error::Store(format!("no coin {}", leaf_id)))?;
			for f in self.store.forfeits_of(leaf_id)? {
				let out = self.forfeit_of(&row, &f)?.output().txout();
				if sp.output.contains(&out) {
					let why = format!("the operator answered the exit with its forfeit for round {} ({}): the wallet takes the preimage \
						from a claim of it, or the refund once its delay has run", f.round, txid);
					self.store.atomically(|s| {
						if f.state == "void" {
							s.set_forfeit_state(&f.leaf_id, &f.round, "signed", "")?;
						}
						s.set_coin_state(leaf_id, "forfeited", &why)
					})?;
					return Ok(Some(json!({"leaf_id": leaf_id, "state": "forfeited", "spent_by": txid, "note": why})));
				}
			}
			// Its checkpoint, of either form (with or without its owner's exit).
			if sp.output.first().is_some_and(|o| [coin.checkpoint(), coin.checkpoint_of(true, o.value.explicit().unwrap_or(0))].iter().any(|c| o.script_pubkey == c.script_pubkey())) {
				let why = format!("taken on the chain by its co-signed checkpoint {}: the transfer it was sent in stands", txid);
				self.store.set_coin_spent(leaf_id, &format!("checkpoint {}", txid))?;
				return Ok(Some(json!({"leaf_id": leaf_id, "state": "spent", "spent_by": txid, "note": why})));
			}
			if let Some(i) = prior["claim_index"].as_u64() {
				let to = self.claim_script(coin, i as u32)?;
				if sp.output.iter().any(|o| o.script_pubkey == to) {
					// The wallet's own claim: the coin is exited once it is final.
					let f = self.chain.finality(&sp.txid())?;
					if f.is_final() {
						return self.exited_by_claim(leaf_id, coin.leaf.lock_policy().as_ref(), &sp, at).map(Some);
					}
					if f.in_chain() {
						// Mined: the schedule follows it at its finality's pace.
						if let Some((st, j, c)) = self.store.exit(leaf_id)? {
							let mut v: Value = serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?;
							if v["mined"] != json!(true) {
								v["mined"] = json!(true);
								self.store.set_exit(leaf_id, &st, &v.to_string(), c.as_deref())?;
							}
						}
					} else if let Some(v) = self.raise_claim(leaf_id, coin, &sp, at, prior, i as u32)? {
						return Ok(Some(v));
					}
					self.store.set_coin_state(leaf_id, "exiting", &format!("claimed by {}, which is {}; the wallet follows the claim until \
						it is final", txid, f.word()))?;
					return Ok(Some(json!({"leaf_id": leaf_id, "state": "claimed", "claim": {"txid": txid, "finality": f.word()}})));
				}
			}
			// D76: a leaf received over Lightning whose output another
			// transaction spends in the mempool (the operator's refund, its
			// timeout past) is claimed back by a claim paying more.
			if let Some(v) = self.outbid_refund(leaf_id, coin, &sp, at, prior)? {
				return Ok(Some(v));
			}
			return Err(Error::Refused(format!("coin {} was spent on the chain by {}, which is none of the wallet's and no spend it signed",
				leaf_id, txid)));
		}
		Ok(None)
	}

	/// Coin `leaf_id` is exited: `claim`, the wallet's own spend of its leaf
	/// at `at`, is final. A lock's leaf (`lock`) ends its lock in the same
	/// write, as the claim's witness says ([`super::lock::lock_ending`]):
	/// CLAIM marks the payee's lock claimed, REFUND the payer's refunded, and
	/// a refund never reads as claimed ([`Wallet::lock_ended`]). Otherwise
	/// the lock's record would keep saying what it said before the chain
	/// took it, `held` or `locked`, and nothing would end it later.
	pub(crate) fn exited_by_claim(&mut self, leaf_id: &str, lock: Option<&arca_covenant::LockPolicy>, claim: &Transaction, at: OutPoint)
		-> Result<Value, Error>
	{
		let txid = claim.txid().to_string();
		let ended = match lock.and_then(|p| super::lock::lock_ending(p, claim, at).map(|e| (p, e))) {
			Some((p, e)) => Some(self.lock_ended(p, e, &txid)?),
			None => None,
		};
		self.store.atomically(|s| {
			if let Some((role, hash, rec)) = &ended {
				super::lock::put_lock(s, role, hash, rec.clone())?;
			}
			s.set_coin_state(leaf_id, "exited", &format!("claimed by {}, final", txid))
		})?;
		let mut v = json!({"leaf_id": leaf_id, "state": "exited", "claim": txid});
		if let Some((role, hash, rec)) = &ended {
			v["lock"] = json!({"payment_hash": hash, "role": role, "state": rec["state"]});
		}
		Ok(v)
	}

	/// Whether the output `out` is on the chain and spent by a transaction
	/// that does not pay `marker`.
	fn spent_not_into(&self, out: &TxOut, marker: &TxOut) -> Result<bool, Error> {
		let from = self.store.meta("birthday")?.and_then(|b| b.parse::<u64>().ok()).unwrap_or(0).saturating_sub(1000);
		let Some((tx, h)) = self.chain.find_payment(out, from)? else { return Ok(false) };
		let vout = tx.output.iter().position(|o| o == out).expect("pays it") as u32;
		Ok(match self.chain.spender(&OutPoint::new(tx.txid(), vout), h)? {
			Some((sp, _)) => !sp.output.contains(marker),
			None => false,
		})
	}

	/// Whether input `i` of a reassignment or a fill whose first committed
	/// output is `marker` can never reach it: its checkpoint spent by
	/// anything but that spend, its coin spent by anything but its
	/// checkpoint (a board's conversion apart), or a coin it rests on cut.
	fn input_cut(&self, i: &arca_covenant::ValidInput, marker: &TxOut) -> Result<bool, Error> {
		let cp = i.checkpoint_output().txout();
		if self.spent_not_into(&cp, marker)? {
			return Ok(true);
		}
		let own = i.coin.output().txout();
		if self.spent_not_into(&own, &cp)? {
			return Ok(true);
		}
		if let Some((board, _)) = i.coin.board() {
			let b = board.output().txout();
			if self.spent_not_into(&b, &cp)? && self.spent_not_into(&b, &own)? {
				return Ok(true);
			}
		}
		Ok(self.paid_elsewhere(&i.coin)?.is_some())
	}

	/// Every reassignment and fill in `coin`'s lineage, its own included,
	/// with its inputs and its first committed output.
	fn spends_of(coin: &ValidCoin, out: &mut Vec<(Vec<arca_covenant::ValidInput>, Option<ValidCoin>, TxOut)>) {
		match &coin.origin {
			ValidOrigin::Transfer { inputs, outputs, .. } => {
				out.push((inputs.clone(), None, outputs[0].txout()));
				inputs.iter().for_each(|i| Self::spends_of(&i.coin, out));
			},
			ValidOrigin::Fill { order, inputs, outputs, .. } => {
				out.push((inputs.clone(), Some((**order).clone()), outputs[0].txout()));
				Self::spends_of(order, out);
				inputs.iter().for_each(|i| Self::spends_of(&i.coin, out));
			},
			ValidOrigin::Leaf { .. } | ValidOrigin::Board { .. } | ValidOrigin::Accumulator { .. } => {},
		}
	}

	/// Starts taking home each coin of the wallet's own that it gave into a
	/// reassignment or a fill in `coin`'s lineage that can never complete,
	/// where that coin's checkpoint has its owner's exit
	/// ([`arca_covenant::checkpoint`]): another input of it, or the order a
	/// fill spends, is spent elsewhere on the chain. The given coin is
	/// brought on the chain, its checkpoint published from the pair the
	/// wallet signed, and once the coin's exit delay has run from the
	/// checkpoint's block the wallet's own key alone claims it
	/// ([`Self::return_by_checkpoint`]). `via` is the coin whose record shows
	/// the reassignment. A good reassignment is never left so: only an input
	/// cut elsewhere starts it. Returns the coins started.
	pub(crate) fn return_given(&mut self, coin: &ValidCoin, via: &str) -> Result<Vec<String>, Error> {
		self.return_given_from(coin, via, None)
	}

	/// [`Self::return_given`], for a coin `via` the wallet does not keep
	/// when `record` gives its record, hex, and the expiry it is checked as
	/// of: each return keeps them, and reads the trade from them.
	pub(crate) fn return_given_from(&mut self, coin: &ValidCoin, via: &str, record: Option<(String, u32)>) -> Result<Vec<String>, Error> {
		let mut spends = vec![];
		Self::spends_of(coin, &mut spends);
		let mut started = vec![];
		for (inputs, order, marker) in spends {
			for (k, i) in inputs.iter().enumerate() {
				if i.checkpoint.exit.is_none() {
					continue;
				}
				let id = i.coin.id.to_string();
				let Some(row) = self.store.coin(&id)? else { continue };
				let Ok(key) = self.coin_key(&row.owner_nonce) else { continue };
				if key.x_only_public_key().0 != i.checkpoint.owner || self.store.exit(&id)?.is_some() {
					continue;
				}
				let mut dead = false;
				if let Some(o) = &order {
					dead |= self.spent_not_into(&o.output().txout(), &marker)? || self.paid_elsewhere(o)?.is_some();
				}
				for (j, other) in inputs.iter().enumerate() {
					if j != k && !dead {
						dead |= self.input_cut(other, &marker)?;
					}
				}
				if !dead {
					continue;
				}
				let claim_index = self.store.take_index(super::keys::RECEIVE)?;
				// What the dead trade made for the wallet is no coin of its
				// own while the given coin comes home: out of the balance, its
				// note saying why, and back should the trade complete after all.
				let undone = self.undo_made_by(&id)?;
				// What the swap's listing shows of the return from now on
				// ([`Self::returns_of`]): the asset and value coming home,
				// and the delay its claim waits from the checkpoint's block.
				let v = json!({"via": via, "claim_index": claim_index, "undone": undone, "asset": i.coin.asset.to_string(),
					"value": i.checkpoint_value.to_string(), "exit_delay_seconds": i.coin.leaf.exit_delay.seconds(),
					"found_at": self.now()?.to_consensus_u32()});
				let mut v = v;
				if let Some((r, expiry)) = &record {
					v["via_record"] = json!(r);
					v["via_expiry"] = json!(expiry);
				}
				let why = format!("the trade it was given into (coin {}'s) can never complete: another coin of it was spent elsewhere on \
					the chain; it comes home by its checkpoint's own exit, no operator signature needed", via);
				self.store.atomically(|s| {
					s.set_exit(&id, "unrolling", &v.to_string(), None)?;
					s.set_coin_state(&id, "exiting", &why)
				})?;
				self.swap_state_of_given(&id, "returning")?;
				started.push(id);
			}
		}
		for id in &started {
			let _ = self.exit(id, None);
		}
		Ok(started)
	}

	/// Marks `lost` every coin the wallet holds whose record rests on the
	/// coin `given` (a coin it gave into a trade that can never complete):
	/// the trade made it, and it can never reach the chain while the spend
	/// that undid the trade stands. Returns them, with the state each had.
	fn undo_made_by(&self, given: &str) -> Result<Vec<(String, String)>, Error> {
		let Some(g) = self.store.coin(given)? else { return Ok(vec![]) };
		let given_record = Self::record_of(&g)?;
		fn rests_on(r: &CoinRecord, on: &CoinRecord) -> bool {
			match r {
				CoinRecord::Transfer(t) => t.inputs.iter().any(|i| i.coin == *on || rests_on(&i.coin, on)),
				CoinRecord::Fill(f) => f.fill.order == *on || rests_on(&f.fill.order, on)
					|| f.fill.inputs.iter().any(|i| i.coin == *on || rests_on(&i.coin, on)),
				_ => false,
			}
		}
		let mut out = vec![];
		for c in self.store.coins_in_states(Self::HOMEWARD)? {
			let Ok(r) = Self::record_of(&c) else { continue };
			if rests_on(&r, &given_record) {
				self.store.set_coin_state(&c.leaf_id, "lost", &format!("the trade that made it was undone: coin {} the wallet gave into \
					it comes home by its checkpoint's own exit; this coin comes back only if the spend that undid the trade leaves the chain",
					given))?;
				out.push((c.leaf_id, c.state));
			}
		}
		Ok(out)
	}

	/// The wallet's coins given into a reassignment or a fill in `coin`'s
	/// lineage that are coming home, or came home, by their checkpoint's
	/// own exit ([`Self::return_given`]).
	pub(crate) fn returning_given(&self, coin: &ValidCoin) -> Result<Vec<String>, Error> {
		let mut spends = vec![];
		Self::spends_of(coin, &mut spends);
		let mut out = vec![];
		for (inputs, _, _) in spends {
			for i in inputs {
				let id = i.coin.id.to_string();
				if let Some((_, j, _)) = self.store.exit(&id)? {
					if serde_json::from_str::<Value>(&j).is_ok_and(|v| v["via"].is_string()) && !out.contains(&id) {
						out.push(id);
					}
				}
			}
		}
		Ok(out)
	}

	/// Marks `returned` every swap of the wallet's that gave coin `leaf_id`
	/// (in its offer or its acceptance): it never completed, and the coin
	/// came home.
	fn swap_returned(&self, leaf_id: &str) -> Result<(), Error> {
		self.swap_state_of_given(leaf_id, "returned")
	}

	/// Sets to `state` every swap of the wallet's that gave coin `leaf_id`
	/// (in its offer or its acceptance), unless it is `returned` already:
	/// `returning` once the wallet knows the swap can never complete and its
	/// coin is coming home, `returned` once the claim is final.
	fn swap_state_of_given(&self, leaf_id: &str, state: &str) -> Result<(), Error> {
		for (id, _, offer, now) in self.store.swaps()? {
			if now == "returned" || now == state {
				continue;
			}
			let accept = self.store.swap(&id)?.and_then(|s| s.2).unwrap_or_default();
			if offer.contains(leaf_id) || accept.contains(leaf_id) {
				self.store.set_swap(&id, state, None)?;
			}
		}
		Ok(())
	}

	/// The wallet's returns of coins given into trades that can never
	/// complete ([`Self::return_given`]), each as the swap listing shows it:
	/// the coin, its asset and the value coming home, when the claim can be
	/// made (`claim_from`, a median time: from the checkpoint's block once it
	/// is in one, else the earliest it could be, `claim_from_estimated`, when
	/// the node answers), the claim once made, and whether it is final
	/// (`done`). Read from the store, so a wallet restored from its
	/// mnemonic, or one that found the trade dead long after, shows the
	/// same, and a listing never waits on the node: without it, a return
	/// whose checkpoint has no block yet shows no `claim_from`.
	pub(crate) fn returns_of(&self) -> Result<Vec<Value>, Error> {
		// The node's time, asked only when a return needs an estimate.
		let mut now: Option<Option<u64>> = None;
		let mut out = vec![];
		for (leaf_id, state, txs, claim) in self.store.returns()? {
			let Ok(v) = serde_json::from_str::<Value>(&txs) else { continue };
			let row = self.store.coin(&leaf_id)?;
			let done = row.as_ref().is_some_and(|r| r.state == "exited");
			// A trade that completed after all leaves the coin spent by it:
			// no return.
			if row.as_ref().is_some_and(|r| r.state == "spent") {
				continue;
			}
			let asset = v["asset"].as_str().map(String::from).or_else(|| row.as_ref().map(|r| r.asset.clone())).unwrap_or_default();
			let value = v["value"].as_str().map(String::from).or_else(|| row.as_ref().map(|r| r.value.to_string())).unwrap_or_default();
			let mut item = json!({"leaf_id": leaf_id, "asset": asset, "value": value, "state": if done { "returned" } else { "returning" },
				"step": state, "via": v["via"]});
			match v["claim_from"].as_u64() {
				Some(t) => item["claim_from"] = json!(t),
				None if !done => {
					if let Some(now) = *now.get_or_insert_with(|| self.now().ok().map(|t| t.to_consensus_u32() as u64)) {
						item["claim_from"] = json!(now + v["exit_delay_seconds"].as_u64().unwrap_or(0));
						item["claim_from_estimated"] = json!(true);
					}
				},
				None => {},
			}
			if let Some(c) = claim {
				item["claim"] = json!(c);
			}
			out.push(item);
		}
		Ok(out)
	}

	/// One step of taking `leaf_id` home by its checkpoint's own exit, as
	/// [`Self::return_given`] started it (`prior`): its path and its
	/// checkpoint brought on the chain from the record of the coin `via`,
	/// then, once the coin's exit delay has run from the checkpoint's block,
	/// the claim by the wallet's own key to one address of the wallet's. The
	/// coin is `exited` once the claim is final. Should the reassignment
	/// spend the checkpoint after all (the spend that cut it left the chain),
	/// the trade completed: the coin is `spent` again, by it.
	fn return_by_checkpoint(&mut self, leaf_id: &str, row: &super::store::CoinRow, prior: &Value, fee_asset: Option<AssetId>)
		-> Result<Value, Error>
	{
		let via = prior["via"].as_str().unwrap_or("").to_string();
		// The coin whose record shows the trade: one the wallet keeps, or,
		// for a coin it refused when it read it, the record the return kept.
		let (record, expiry) = match self.store.coin(&via)? {
			Some(vrow) => (Self::record_of(&vrow)?, vrow.expiry),
			None => {
				let r = prior["via_record"].as_str().ok_or_else(|| Error::Store(format!("no coin {}", via)))?;
				let r = CoinRecord::from_bytes(&super::chain::unhex(r)?).map_err(|e| Error::Store(e.to_string()))?;
				(r, prior["via_expiry"].as_u64().unwrap_or(u32::MAX as u64) as u32)
			},
		};
		let now = self.now()?;
		let policy = self.followed_policy(expiry, now);
		let txs = self.accepted_bases(&record)?;
		let vcoin = self.resolve(&record, &txs, &policy).map_err(|e| Error::Refused(e.to_string()))?;
		let mut spends = vec![];
		Self::spends_of(&vcoin, &mut spends);
		let (i, marker) = spends.iter().find_map(|(ins, _, m)| ins.iter().find(|i| i.coin.id.to_string() == leaf_id).map(|i| (i.clone(), m.clone())))
			.ok_or_else(|| Error::Store(format!("coin {} is no input in the record of coin {}", leaf_id, via)))?;
		let key = self.coin_key(&row.owner_nonce)?;
		let (asset, value) = (i.coin.asset, i.checkpoint_value);
		let claim_index = prior["claim_index"].as_u64().unwrap_or(0) as u32;
		// A supervised coin lands where its leaf would: P2WPKH of the
		// wallet's landing key, where the issuer's freeze binds.
		let to = match i.checkpoint.exit.and_then(|e| e.landing) {
			Some(l) => l.script_pubkey(),
			None => self.keys.onchain_script(super::keys::RECEIVE, claim_index)?,
		};
		let cp_out = i.checkpoint_output().txout();
		// The checkpoint spent: by the wallet's claim, or by the trade after all.
		let from = self.store.meta("birthday")?.and_then(|b| b.parse::<u64>().ok()).unwrap_or(0).saturating_sub(1000);
		if let Some((tx, h)) = self.chain.find_payment(&cp_out, from)? {
			let vout = tx.output.iter().position(|o| *o == cp_out).expect("pays it") as u32;
			if let Some((sp, _)) = self.chain.spender(&OutPoint::new(tx.txid(), vout), h)? {
				let txid = sp.txid().to_string();
				if sp.output.contains(&marker) {
					// The coins the trade made are the wallet's again, as they
					// were before the return: the next re-check follows them.
					for u in prior["undone"].as_array().cloned().unwrap_or_default() {
						let (Some(id), Some(was)) = (u[0].as_str(), u[1].as_str()) else { continue };
						if self.store.coin(id)?.is_some_and(|c| c.state == "lost") {
							self.store.set_coin_state(id, was, &format!("the trade that made it completed after all, by {}", txid))?;
						}
					}
					self.store.set_coin_spent(leaf_id, &format!("its trade completed after all, by {}", txid))?;
					self.swap_state_of_given(leaf_id, "done")?;
					return Ok(json!({"leaf_id": leaf_id, "state": "spent", "spent_by": txid,
						"note": "the trade it was given into completed after all"}));
				}
				// The wallet's own claim: paid to its claim address, or, for a
				// wallet restored since (which drew another address), spent by
				// the checkpoint's exit leaf, which only the coin's own key
				// signs.
				let at = OutPoint::new(tx.txid(), vout);
				let by_exit = sp.input.iter().find(|x| x.previous_output == at).is_some_and(|x| {
					let w = &x.witness.script_witness;
					w.len() >= 2 && i.checkpoint.exit_script().is_some_and(|e| w[w.len() - 2] == e.to_bytes())
				});
				if by_exit || sp.output.iter().any(|o| o.script_pubkey == to) {
					let f = self.chain.finality(&sp.txid())?;
					if f.is_final() {
						self.store.set_coin_state(leaf_id, "exited", &format!("returned: its trade never completed; claimed by its \
							checkpoint's exit, {}, final", txid))?;
						self.swap_returned(leaf_id)?;
						return Ok(json!({"leaf_id": leaf_id, "state": "exited", "returned": true, "claim": txid}));
					}
					return Ok(json!({"leaf_id": leaf_id, "state": "claimed", "returned": true, "claim": {"txid": txid, "finality": f.word()}}));
				}
				return Err(Error::Refused(format!("the checkpoint of coin {} was spent on the chain by {}, which is none of the wallet's",
					leaf_id, txid)));
			}
		}
		let fee_asset = fee_asset.or(prior["fee_asset"].as_str().and_then(|a| AssetId::from_str(a).ok()));
		let mut payer = Payer { asset: fee_asset, moved: Some(asset), coin: None, change: None, used: vec![], min_fee: 0, anchor: true, reserve_only: false, ceiling: None };
		let mut path = vec![];
		Self::path_outputs(&i.coin, &mut path);
		path.push(cp_out.clone());
		let here = Here { outputs: path.clone(), at: self.chain.locate(&path)? };
		let mut built = vec![];
		let cp_at = self.checkpoints(std::slice::from_ref(&i), &mut payer, &mut built, &here)?[0];
		let mut steps = vec![];
		for u in &built {
			let t = &u.tx;
			match self.chain.broadcast(t) {
				Ok(txid) => steps.push(json!({"txid": txid.to_string(), "vsize": t.vsize()})),
				Err(e) => return Ok(json!({"leaf_id": leaf_id, "state": "unrolling", "returning": true, "broadcast": steps,
					"error": e.to_string()})),
			}
		}
		let mut v = prior.clone();
		v["leaf"] = json!(cp_at.to_string());
		v["fee_asset"] = json!(payer.asset.map(|a| a.to_string()));
		if !self.chain.finality(&cp_at.txid)?.in_chain() {
			self.store.set_exit(leaf_id, "unrolling", &v.to_string(), None)?;
			return Ok(json!({"leaf_id": leaf_id, "state": "unrolling", "returning": true, "broadcast": steps, "checkpoint": cp_at.to_string(),
				"next": "the checkpoint is not in a block yet"}));
		}
		payer.anchor = false;
		let claim = self.key_spend(&mut payer, &key, &|f| {
			let out = match f {
				FeeSource::Reserve | FeeSource::Split { .. } => {
					let fee = self.fee_for(asset, 220)?;
					if fee >= value {
						return Err(Error::Refused(format!("the checkpoint's {} atoms do not cover its exit's fee", value)));
					}
					ExplicitOutput::new(asset, value - fee, to.clone())
				},
				FeeSource::Coin { .. } | FeeSource::Burning { .. } => ExplicitOutput::new(asset, value, to.clone()),
			};
			i.checkpoint.exit_tx(cp_at, asset, value, &[out], f).map_err(|e| Error::Refused(e.to_string()))
		})?;
		match self.chain.broadcast_any_fee(&claim.tx) {
			Ok(txid) => {
				self.store.set_exit(leaf_id, "claimed", &v.to_string(), Some(&txid.to_string()))?;
				self.store.set_coin_state(leaf_id, "exiting", &format!("returning: claimed by its checkpoint's exit, {}; the wallet follows \
					the claim until it is final", txid))?;
				Ok(json!({"leaf_id": leaf_id, "state": "claimed", "returned": true, "claim": {"txid": txid.to_string(), "vsize": claim.tx.vsize()}}))
			},
			Err(e) if e.to_string().contains("non-BIP68-final") => {
				if let Some(h) = self.chain.finality(&cp_at.txid)?.height() {
					if let Some(mtp) = self.chain.median_time_at(h)? {
						v["claim_from"] = json!(mtp as u64 + i.coin.leaf.exit_delay.seconds());
					}
				}
				self.store.set_exit(leaf_id, "waiting", &v.to_string(), None)?;
				Ok(json!({"leaf_id": leaf_id, "state": "waiting", "returning": true, "broadcast": steps, "checkpoint": cp_at.to_string(),
					"claim_from": v["claim_from"]}))
			},
			Err(e) => Ok(json!({"leaf_id": leaf_id, "state": "waiting", "returning": true, "error": e.to_string()})),
		}
	}

	/// When `coin` cannot reach the chain because a coin it rests on was spent
	/// otherwise: that coin's output (or its board's) spent on the chain by
	/// something other than `coin`'s checkpoint of it, or that checkpoint
	/// spent by a reassignment `coin` is no output of. The operator
	/// co-signed another spend of the coin, which reached the chain first.
	/// Says so, or `None`.
	pub(crate) fn paid_elsewhere(&self, coin: &ValidCoin) -> Result<Option<(String, elements::Txid)>, Error> {
		self.paid_elsewhere_in(coin, &Reach::whole())
	}

	/// [`Self::paid_elsewhere`], reading the chain within `reach`. A board is
	/// read where its record names it, and its spender, when it is the
	/// board's conversion into the coin's leaf, is followed to the leaf's; a
	/// checkpoint where the spend that pays it is. Nothing is read of a coin
	/// while every output it rests on on the chain stands
	/// ([`ValidCoin::roots`]).
	fn paid_elsewhere_in(&self, coin: &ValidCoin, reach: &Reach) -> Result<Option<(String, elements::Txid)>, Error> {
		let (order, inputs) = match &coin.origin {
			ValidOrigin::Transfer { inputs, .. } => (None, inputs),
			ValidOrigin::Fill { order, inputs, .. } => (Some(order), inputs),
			ValidOrigin::Leaf { .. } | ValidOrigin::Board { .. } | ValidOrigin::Accumulator { .. } => return Ok(None),
		};
		let from = self.store.meta("birthday")?.and_then(|b| b.parse::<u64>().ok()).unwrap_or(0).saturating_sub(1000);
		let mine = coin.output().txout();
		// What spends `out`, the output of a coin resting on `roots`, found
		// on the chain.
		let spent_by = |out: &TxOut, roots: &[OutPoint]| -> Result<Option<(Transaction, Option<u64>)>, Error> {
			let Some(start) = self.path_from(roots, from, reach)? else { return Ok(None) };
			let Some((tx, h)) = self.payment_in(out, start, reach)? else { return Ok(None) };
			let vout = tx.output.iter().position(|o| o == out).expect("pays it") as u32;
			self.spender_in(&OutPoint::new(tx.txid(), vout), h, reach)
		};
		// What spends `out`, paid by `tx` at height `h` (`None`: in the
		// mempool, where alone its spender can be then).
		let then = |tx: &Transaction, h: Option<u64>, out: &TxOut| -> Result<Option<(Transaction, Option<u64>)>, Error> {
			let Some(vout) = tx.output.iter().position(|o| o == out) else { return Ok(None) };
			self.spender_in(&OutPoint::new(tx.txid(), vout as u32), h.unwrap_or(u64::MAX), reach)
		};
		let elsewhere = |id: &arca_covenant::LeafId, sp: &Transaction| (format!("coin {} it rests on is spent on the chain by {}, which \
			is not this coin's way out: the operator co-signed another spend of coin {} (a payment, or a forfeit), which reached the \
			chain first, so this coin cannot be brought on the chain", id, sp.txid(), id), sp.txid());
		// A fill's order coin, spent on the chain by anything but this fill
		// (another fill, a cancel, its landing), leaves this coin out.
		if let Some(o) = order {
			if let Some((sp, _)) = spent_by(&o.output().txout(), &o.roots())? {
				if !sp.output.contains(&mine) {
					return Ok(Some(elsewhere(&o.id, &sp)));
				}
			}
			if let Some(why) = self.paid_elsewhere_in(o, reach)? {
				return Ok(Some(why));
			}
		}
		for i in inputs {
			let cp = i.checkpoint_output().txout();
			let own = i.coin.output().txout();
			let spent = match i.coin.board() {
				// The board output, where the record names it: spent by the
				// board's conversion into the coin's leaf, the leaf is looked
				// at as well, its own spender then. Its spender is in no block
				// while the board is in none.
				Some((_, at)) => {
					let h = self.chain.tx_block(&at.txid)?.map_or(u64::MAX, |(_, h)| h);
					match self.spender_in(&at, h, reach)? {
						Some((sp, sh)) if !sp.output.contains(&cp) && sp.output.contains(&own) => then(&sp, sh, &own)?,
						other => other,
					}
				},
				None => spent_by(&own, &i.coin.roots())?,
			};
			if let Some((sp, sh)) = spent {
				if !sp.output.contains(&cp) {
					return Ok(Some(elsewhere(&i.coin.id, &sp)));
				}
				// This coin's checkpoint of it: then this coin's reassignment.
				if let Some((re, _)) = then(&sp, sh, &cp)? {
					if !re.output.contains(&mine) {
						return Ok(Some(elsewhere(&i.coin.id, &re)));
					}
				}
			}
			if let Some(why) = self.paid_elsewhere_in(&i.coin, reach)? {
				return Ok(Some(why));
			}
		}
		Ok(None)
	}

	/// When a batch output `coin` rests on, or a node or entry of its path
	/// below it, was spent on the chain by a transaction that is not the next
	/// step of that path (the operator's sweep, once the batch has expired and
	/// its token waited the notice): why, and that transaction. `None`
	/// otherwise, and for a coin resting on boards alone (a board has no
	/// sweep).
	pub(crate) fn swept(&self, coin: &ValidCoin) -> Result<Option<(String, elements::Txid)>, Error> {
		self.swept_in(coin, &Reach::whole())
	}

	/// [`Self::swept`], reading the chain within `reach`; nothing is read of
	/// a batch whose output stands.
	fn swept_in(&self, coin: &ValidCoin, reach: &Reach) -> Result<Option<(String, elements::Txid)>, Error> {
		match &coin.origin {
			ValidOrigin::Accumulator { valid, .. } => {
				// The batch output, followed through its exits, spent while
				// this leaf was still in it by a transaction that is no exit.
				if let BatchNow::Swept(state, at, sp) = self.accumulator_now(valid, &[], reach)? {
					if !state.bitmap.is_left(valid.exit.slot) {
						return Ok(Some((format!("coin {} rests on output {} of its accumulator batch, which {} spent on the chain: no exit \
							from the batch, but the operator's sweep of it past its expiry and notice", coin.id, at, sp.txid()), sp.txid())));
					}
				}
				// The entry an exit paid, spent by something other than its
				// unlock into the leaf: its sweep after the notice.
				let from = self.store.meta("birthday")?.and_then(|b| b.parse::<u64>().ok()).unwrap_or(0).saturating_sub(1000);
				let Some(start) = self.path_from(&coin.roots(), from, reach)? else { return Ok(None) };
				let entry = valid.entry_output().txout();
				if let Some((tx, h)) = self.payment_in(&entry, start, reach)? {
					let vout = tx.output.iter().position(|o| *o == entry).expect("pays it") as u32;
					if let Some((sp, _)) = self.spender_in(&OutPoint::new(tx.txid(), vout), h, reach)? {
						if !sp.output.contains(&coin.output().txout()) {
							return Ok(Some((format!("coin {} rests on its entry {}:{}, which {} spent on the chain: not its unlock into the \
								leaf, but the operator's sweep past the batch's expiry and notice", coin.id, tx.txid(), vout, sp.txid()),
								sp.txid())));
						}
					}
				}
				Ok(None)
			},
			ValidOrigin::Leaf { valid, .. } => {
				let from = self.store.meta("birthday")?.and_then(|b| b.parse::<u64>().ok()).unwrap_or(0).saturating_sub(1000);
				let Some(start) = self.path_from(&coin.roots(), from, reach)? else { return Ok(None) };
				let b = &valid.branch;
				let mut steps: Vec<TxOut> = b.nodes.iter().map(|n| n.output().txout()).collect();
				steps.push(b.entry_output().txout());
				steps.push(coin.output().txout());
				for pair in steps.windows(2) {
					let Some((tx, h)) = self.payment_in(&pair[0], start, reach)? else { continue };
					let vout = tx.output.iter().position(|o| *o == pair[0]).expect("pays it") as u32;
					let Some((sp, _)) = self.spender_in(&OutPoint::new(tx.txid(), vout), h, reach)? else { continue };
					if !sp.output.contains(&pair[1]) {
						return Ok(Some((format!("coin {} rests on output {}:{} of its batch, which {} spent on the chain: no step of the \
							coin's exit, but the operator's sweep of the batch past its expiry and notice", coin.id, tx.txid(), vout, sp.txid()),
							sp.txid())));
					}
				}
				Ok(None)
			},
			ValidOrigin::Transfer { inputs, .. } => {
				for i in inputs {
					if let Some(w) = self.swept_in(&i.coin, reach)? {
						return Ok(Some(w));
					}
				}
				Ok(None)
			},
			ValidOrigin::Fill { order, inputs, .. } => {
				if let Some(w) = self.swept_in(order, reach)? {
					return Ok(Some(w));
				}
				for i in inputs {
					if let Some(w) = self.swept_in(&i.coin, reach)? {
						return Ok(Some(w));
					}
				}
				Ok(None)
			},
			ValidOrigin::Board { .. } => Ok(None),
		}
	}

	/// Where a search for an output of a coin resting on `roots` starts:
	/// `None` while every root stands, in the chain and the mempool (nothing
	/// made from one can be on the chain: [`ValidCoin::roots`]); else the
	/// lowest block holding a spent root, below which nothing of the path
	/// can be, and, for a search to the tip, never below `from`.
	fn path_from(&self, roots: &[OutPoint], from: u64, reach: &Reach) -> Result<Option<u64>, Error> {
		Ok(self.chain.descendants_from(roots, from)?.map(|h| if reach.blocks.is_some() { h } else { h.max(from) }))
	}

	/// The first transaction from `from` up that pays `out`, and its height,
	/// read within `reach`.
	fn payment_in(&self, out: &TxOut, from: u64, reach: &Reach) -> Result<Option<(Transaction, u64)>, Error> {
		let Some(blocks) = reach.blocks else { return self.chain.find_payment(out, from) };
		Ok(match self.chain.find_payment_within(out, from, blocks)? {
			Search::Found(f) => Some(f),
			Search::Absent => None,
			Search::CutShort { .. } => {
				reach.short.set(true);
				None
			},
		})
	}

	/// The transaction that spends `at`, and its height (`None`: in the
	/// mempool): the one the path names ([`Self::named_spenders`]), or found
	/// in the mempool or the blocks from `from` up, within `reach`.
	fn spender_in(&self, at: &OutPoint, from: u64, reach: &Reach) -> Result<Option<(Transaction, Option<u64>)>, Error> {
		if let Some(s) = reach.named.get(at) {
			return Ok(Some(s.clone()));
		}
		let Some(blocks) = reach.blocks else { return self.chain.spender(at, from) };
		Ok(match self.chain.spender_within(at, from, blocks)? {
			Search::Found(s) => Some(s),
			Search::Absent => None,
			Search::CutShort { .. } => {
				reach.short.set(true);
				None
			},
		})
	}

	/// The spenders of outputs of a coin's path that where the path stands
	/// now names, each read by its id and no block read: from the
	/// transaction of each output of `path` found at `at` (unspent, in a block
	/// or the mempool: [`super::chain::ChainSource::locate`]), back through
	/// every input of it that spends an output of the path, transaction by
	/// transaction, up to the outputs `roots` the path starts from. An input
	/// of a transaction in the chain or the mempool names the one transaction
	/// there that spends its output: a board's conversion found from the
	/// leaf it pays, a checkpoint from the reassignment that spends it. At
	/// most one transaction for each output of the path is read back so.
	fn named_spenders(&self, path: &[TxOut], at: &[Option<OutPoint>], roots: &[OutPoint])
		-> Result<HashMap<OutPoint, (Transaction, Option<u64>)>, Error>
	{
		let mut named = HashMap::new();
		let mut todo: Vec<Txid> = at.iter().flatten().map(|o| o.txid).collect();
		let mut read: HashSet<Txid> = HashSet::new();
		while let Some(txid) = todo.pop() {
			// A root's transaction is where the path starts: what it spends
			// is none of it.
			if read.len() >= path.len() || roots.iter().any(|r| r.txid == txid) || !read.insert(txid) {
				continue;
			}
			let Some(tx) = self.chain.transaction(&txid)? else { continue };
			let height = self.chain.tx_block(&txid)?.map(|(_, h)| h);
			for i in &tx.input {
				let prev = i.previous_output;
				if roots.contains(&prev) {
					named.insert(prev, (tx.clone(), height));
					continue;
				}
				let Some(parent) = self.chain.transaction(&prev.txid)? else { continue };
				if parent.output.get(prev.vout as usize).is_some_and(|o| path.contains(o)) {
					named.insert(prev, (tx.clone(), height));
					todo.push(prev.txid);
				}
			}
		}
		Ok(named)
	}

	/// The reach of a check of `coin`'s path for a final spend that cut it
	/// ([`Self::final_cut_in`]): `blocks` of the chain from where each search
	/// starts (the coin's exit window, [`exit_window_blocks`]), or every block
	/// to the tip without them; and the spenders where its path stands now
	/// names ([`Self::named_spenders`]), read by their ids in either.
	fn reach_of(&self, coin: &ValidCoin, blocks: Option<u64>) -> Result<Reach, Error> {
		let mut path = vec![];
		Self::path_outputs(coin, &mut path);
		let at = self.chain.locate(&path)?;
		let named = self.named_spenders(&path, &at, &coin.roots())?;
		Ok(Reach { blocks, named, short: Cell::new(false) })
	}

	/// Whether a spend that is no step of `coin`'s exit, and is final, has cut
	/// its path: the operator's sweep of a batch it rests on
	/// ([`Self::swept`]), or another spend the operator co-signed of a coin it
	/// rests on ([`Self::paid_elsewhere`]). While it has, the coin is lost,
	/// whatever round it rests on stands; a rollback that leaves that spend
	/// not final makes it the wallet's again.
	///
	/// This is what decides whether a lost coin is the wallet's again (a
	/// round or a board it rests on final in the chain again), so it reads
	/// the whole answer, as an exit does: nothing while every output the coin
	/// rests on stands; a spend the path names where it stands now (a board's
	/// conversion into the coin's leaf, a checkpoint of it) by its id, no
	/// block read ([`Self::named_spenders`]); any other in every block from
	/// where it can be to the tip, never within a window of them alone
	/// ([`Self::final_cut`]). A search cut short would be held a cut: a coin
	/// is never made spendable again past a spend the wallet did not read.
	pub(crate) fn cut_by_final_spend(&self, coin: &ValidCoin) -> Result<bool, Error> {
		let cut = self.final_cut_in(coin, None)?;
		Ok(cut.cut || cut.short)
	}

	/// [`Self::cut_by_final_spend`] as a mailbox read asks it, and whether its
	/// search was cut short. Nothing is read while every output the coin rests
	/// on on the chain stands ([`ValidCoin::roots`]); a spend the path names
	/// where it stands now is read by its id ([`Self::named_spenders`]); any
	/// other is looked for in the coin's exit window of blocks from where it
	/// can be ([`exit_window_blocks`]), never every block to the tip. A search
	/// that stops there, below the tip, says so (`short`), and the spend above
	/// those blocks it did not read is not called a cut: a final cut is only
	/// ever one the wallet saw. A coin kept so is held out of every spend and
	/// its exit, which reads to the tip, taken at once.
	pub(crate) fn final_cut(&self, coin: &ValidCoin) -> Result<Cut, Error> {
		self.final_cut_in(coin, Some(exit_window_blocks(coin)))
	}

	/// [`Self::final_cut`], each search reading at most `blocks` blocks, or to
	/// the tip without them ([`Self::reach_of`]).
	fn final_cut_in(&self, coin: &ValidCoin, blocks: Option<u64>) -> Result<Cut, Error> {
		if self.chain.descendants_from(&coin.roots(), 0)?.is_none() {
			return Ok(Cut::default());
		}
		let reach = self.reach_of(coin, blocks)?;
		let mut cut = false;
		if let Some((_, by)) = self.swept_in(coin, &reach)? {
			cut = self.chain.finality(&by)?.is_final();
		}
		if !cut {
			if let Some((_, by)) = self.paid_elsewhere_in(coin, &reach)? {
				cut = self.chain.finality(&by)?.is_final();
			}
		}
		Ok(Cut { cut, short: reach.short.get() })
	}

	/// Moves on every exit the wallet has started, with the fee asset each was
	/// started with.
	pub(crate) fn progress_exits(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for c in self.store.coins_in("exiting")? {
			match self.slice_item(&c.leaf_id) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let mut v = self.exit(&c.leaf_id, None).unwrap_or_else(|e| json!({"leaf_id": c.leaf_id, "error": e.to_string()}));
			// A step that waits in the mempool is sped up, by itself.
			match self.speed_up_exit(&c.leaf_id) {
				Ok(Some(s)) => v["sped_up"] = s,
				Ok(None) => {},
				Err(e) => v["sped_up"] = json!({"error": e.to_string()}),
			}
			out.push(v);
		}
		Ok(out)
	}

	/// The witness of the operator's signer's record and the server's `info`,
	/// patiently: one that fails for want of an answer (none, a timeout, a
	/// 5xx, `rate_limited`, an answer without the signer's proof) is tried
	/// again with back-off, from a second and doubling to sixteen, until one
	/// succeeds or [`Wallet::witness_patience`] has run, the last try a
	/// second past it, so a server restarting for that long is reached; a
	/// refusal, or a rollback proven, is not. One failed witness decides
	/// nothing. Returns the witness (or its last failure), why `info` fails if
	/// it does, how many times it asked, and whether it waited the patience
	/// out: it gave up for want of an answer, not at an answer (a refusal, a
	/// rollback, a success), which ends it at once.
	fn reach_operator(&mut self) -> (Result<Value, Error>, Option<Error>, u32, bool) {
		let start = web_time::Instant::now();
		let mut wait = std::time::Duration::from_secs(1);
		let mut tries = 0;
		loop {
			tries += 1;
			let w = self.witness();
			let info = match &w {
				Ok(v) if !v["rolled_back"].is_null() => return (w, None, tries, false),
				Ok(_) => match self.server_info() {
					Ok(_) => return (w, None, tries, false),
					Err(e @ Error::Unreachable(_)) => Some(e),
					Err(e) => return (w, Some(e), tries, false),
				},
				Err(Error::Unreachable(_)) => None,
				Err(_) => return (w, None, tries, false),
			};
			let spent = start.elapsed();
			if spent >= self.witness_patience {
				return (w, info, tries, true);
			}
			// The last wait ends a second past the patience, never before it.
			sequentia_ext::platform::sleep(wait.min(self.witness_patience - spent + std::time::Duration::from_secs(1)));
			super::chain::gap();
			wait = (wait * 2).min(std::time::Duration::from_secs(16));
		}
	}

	/// The exit steps whose date has come, asking nothing of the operator
	/// (D67): every leaf received over Lightning whose claim has had no
	/// co-signed answer by its home date taken home by its claim
	/// and every coin given up for an offboard whose preimage has not come by
	/// the last date that leaves its way back whole
	/// ([`Self::home_received`]), then every exit under way moved on
	/// ([`Self::progress_exits`]): an unroll broadcast again, a claim made
	/// once its delay has run, a claim broadcast again until it is mined,
	/// raised when the node's floor rose or, for a received leaf, as its
	/// timeout nears (D76), and a refund of a received leaf in the mempool
	/// replaced by a claim paying more. A coin whose refresh has not
	/// completed by its home date (D57) goes home after the operator is
	/// asked, so a refresh or payment it completes in the same `sync` keeps
	/// it. Returns the coins taken home and the exits moved on.
	fn exit_steps(&mut self) -> (Vec<Value>, Vec<Value>) {
		let home = self.home_received().map(|h| h.into_iter().filter(|v| !v["exit"].is_null() || v["participation"].is_string()).collect())
			.unwrap_or_else(|e| vec![json!({"error": e.to_string()})]);
		let exits = self.progress_exits().unwrap_or_else(|e| vec![json!({"error": e.to_string()})]);
		if let Ok(now) = self.now() {
			let _ = self.store.set_meta(super::wallet::LAST_EXITS, &now.to_consensus_u32().to_string());
		}
		(home, exits)
	}

	/// Whether an exit step's date came after median time `since` and by
	/// `now`: a received leaf's home date, the last date for a coin given up
	/// for an offboard whose preimage has not come, an exit's claim once its delay has
	/// run, or, two blocks after `since`, an unroll not yet in a block or a
	/// claim not yet mined. Asks nothing of the operator.
	fn exit_date_between(&self, since: u32, now: u32) -> Result<bool, Error> {
		let came = |t: u32| t > since && t <= now;
		for (_, at) in self.receive_home_dates()? {
			if came(at) {
				return Ok(true);
			}
		}
		if self.offboard_waits().unwrap_or_default().iter().any(|w| !w.coins.is_empty() && w.by.is_some_and(came)) {
			return Ok(true);
		}
		for c in self.store.coins_in("exiting")? {
			let Some((state, j, _)) = self.store.exit(&c.leaf_id)? else { continue };
			let v: Value = serde_json::from_str(&j).unwrap_or(Value::Null);
			let due = match state.as_str() {
				"waiting" => v["claim_from"].as_u64().is_some_and(|t| came(t.min(u32::MAX as u64) as u32)),
				"claimed" => v["mined"] != json!(true) && now >= since.saturating_add(super::wallet::EXIT_STEP),
				_ => now >= since.saturating_add(super::wallet::EXIT_STEP),
			};
			if due {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// While `sync` asks the operator: the exit steps whose date came since
	/// they were last taken, taken at once, so an operator that answers
	/// slowly holds back no claim. A step of `sync`, and of each page of its
	/// mailbox read.
	pub(crate) fn exits_meanwhile(&mut self) -> bool {
		let Some(since) = *self.exit_watch.borrow() else { return false };
		let Ok(now) = self.now().map(|n| n.to_consensus_u32()) else { return false };
		if !self.exit_date_between(since, now).unwrap_or(false) {
			return false;
		}
		// Outside the slice of the step under way: these steps are not its
		// items.
		let slice = self.slice.borrow_mut().take();
		let (home, exits) = self.exit_steps();
		*self.slice.borrow_mut() = slice;
		*self.exit_watch.borrow_mut() = Some(now);
		let mut done = self.exits_done.borrow_mut();
		done.0.extend(home);
		done.1.extend(exits);
		true
	}

	/// The exit steps whose date has come, and nothing else: no call to the
	/// operator (D67). For a client woken by its schedule's `next_exit_at`,
	/// which `sync` would also meet; `sync` takes the same steps before it
	/// asks the operator anything. What it says includes `schedule`.
	pub fn sync_exits(&mut self) -> Result<Value, Error> {
		let _ = self.recheck()?;
		let (home, exits) = self.exit_steps();
		let schedule = self.sync_schedule().unwrap_or_else(|e| json!({"error": e.to_string()}));
		Ok(json!({"home": home, "exits": exits, "schedule": schedule}))
	}

	/// Everything the wallet does on its own: first, before it asks the
	/// operator anything, the re-check of every coin against the chain and
	/// every exit step whose date has come ([`Self::sync_exits`]); then
	/// board registrations and transfer requests the server never
	/// answered, the mailbox, every participation as far as it can go, the
	/// refresh of every coin in its refresh window, every forfeit it signed
	/// without the preimage in hand, followed on the chain, every coin it
	/// cannot have refreshed in time taken home, and every exit it started
	/// (D57), moved on again. While it asks the operator, an exit step whose
	/// date comes is taken at once. What it says includes `schedule`
	/// ([`Wallet::sync_schedule`]): when it must run next.
	pub fn sync(&mut self) -> Result<Value, Error> {
		self.sync_catching_up(true)
	}

	/// [`Self::sync`]; with `catch_up` false, without the catch-up between
	/// stores of one mnemonic ([`Self::catch_up`]): for a program that is the
	/// only store of its mnemonic (a service wallet on one machine), where the
	/// catch-up can find nothing, and reads every coin ever served to the
	/// mailbox key to find it. Every other step runs as in [`Self::sync`].
	pub fn sync_catching_up(&mut self, catch_up: bool) -> Result<Value, Error> {
		self.sync_parts(catch_up, true)
	}

	/// [`Self::sync_catching_up`]; with `deposits` false, without the
	/// watchtowers' step ([`Self::progress_deposits`]), which the program runs
	/// on its own as the command `deposits` after it: a program that answers
	/// others from the wallet (a maker's firm offer) then finds the library
	/// free between the two. The deposits answer nothing anyone waits on.
	pub fn sync_parts(&mut self, catch_up: bool, deposits: bool) -> Result<Value, Error> {
		self.sync_with(catch_up, deposits, true, None)
	}

	/// [`Self::sync_parts`]; with `budget_ms`, in slices ([`super::slice`]):
	/// it stops at the first safe point past that many milliseconds, answers
	/// `more: true`, and the next call with the same arguments goes on.
	pub fn sync_sliced(&mut self, catch_up: bool, deposits: bool, budget_ms: Option<u64>) -> Result<Value, Error> {
		self.sync_with(catch_up, deposits, true, budget_ms)
	}

	/// [`Self::sync_sliced`]; with `history` false, without the step of a
	/// restore's history ([`Self::restore_history`]): the sync that ends a
	/// restore, which leaves the history to the syncs after it.
	pub(crate) fn sync_with(&mut self, catch_up: bool, deposits: bool, history: bool, budget_ms: Option<u64>) -> Result<Value, Error> {
		let guard = SyncGuard(self);
		guard.0.statuses_read.borrow_mut().clear();
		*guard.0.trees_read.borrow_mut() = Some(Default::default());
		guard.0.pass_works(false);
		guard.0.sync_slice(catch_up, deposits, history, budget_ms)
	}

	/// Whether a step of `sync` works with the operator now: the pass's
	/// witness succeeded and proved no rollback (`talk`), no witness has
	/// failed since ([`Self::pass_lost`]), and one stands within
	/// [`super::wallet::WITNESS_FOR`], taken again here when the last is
	/// older ([`Self::witnessed_now`]). So no step starts its work with the
	/// operator on a witness that is not current, in one call or in slices.
	fn talks(&self, talk: bool) -> bool {
		talk && self.witnessed_now().is_ok()
	}

	/// What `sync` says when the operator cannot be reached, `e` being why.
	fn unreachable_said(&self, e: &str) -> Value {
		let busy = e.contains("rate_limited");
		json!({"why": e, "note": self.spelling.say(if busy {
			"the server asks the wallet to slow down (rate_limited): nothing is decided on that; the wallet asks again at its next \
			sync. Nothing is taken on the chain for want of an answer before a coin's home_from (a day before its exit date); run \
			{sync} at least once a day while the wallet holds a coin off the chain or waits for a payment"
		} else {
			"the operator cannot be reached now: nothing is taken on the chain for that before a coin's home_from (a day before its \
			exit date, exit_by); from then sync takes it on the chain unless its refresh has completed. Run {sync} at least \
			once a day while the wallet holds a coin off the chain or waits for a payment"
		})})
	}

	/// [`Self::sync_with`], one call of it.
	fn sync_slice(&mut self, catch_up: bool, deposits: bool, history: bool, budget_ms: Option<u64>) -> Result<Value, Error> {
		let budget = budget_ms.map(std::time::Duration::from_millis);
		let now = self.now()?.to_consensus_u32();
		let args = json!([catch_up, deposits, history]);
		let resumed = match budget_ms {
			Some(_) => self.sync_resume(now, &args)?,
			// A whole pass ends every pass under way.
			None => {
				self.store.delete_meta(super::slice::SYNC_RESUME)?;
				None
			},
		};
		let again;
		// Whether the pass's witness and `info` stand for this slice: it
		// resumes the pass on the tip they were taken at, and a witness
		// stands in this process (one that succeeded within
		// [`super::wallet::WITNESS_FOR`]). A pass's witness is never taken
		// as good on its record alone.
		let mut kept = false;
		// What each part of the slice cost, from here: the re-check and the
		// exit steps before the pass's own steps are counted as steps too
		// (`recheck`, `early exits`), so no work of a slice goes unnamed.
		let mut steps = Steps::start(self);
		// One scan of the node's set of unspent outputs a view answers every
		// exit's path and the on-chain windows ([`Self::scan_watched`]).
		self.scan_watched();
		let mut r = match resumed {
			Some(mut r) => {
				r.slices += 1;
				// The re-check every other command runs at its start, as the
				// chain may have moved since the last slice: the lineage watch
				// while the tip is the one the last complete re-check ran at,
				// the whole re-check when it is not. Its changes join the
				// pass's.
				again = match self.tip_rechecked()? {
					Some(tip) => {
						kept = r.witnessed.as_deref() == Some(tip.as_str()) && self.witness_stands();
						self.recheck_lineages()?
					},
					None => self.recheck()?,
				};
				steps.lap(self, "recheck");
				if let (Some(all), Some(new)) = (r.out.get_mut("recheck").and_then(|v| v["changes"].as_array_mut()),
					again["changes"].as_array())
				{
					all.extend(new.iter().cloned());
				}
				// A reorganisation any slice's re-check found is the pass's.
				if again["reorganised"] == json!(true) {
					if let Some(all) = r.out.get_mut("recheck").filter(|v| v.is_object()) {
						all["reorganised"] = json!(true);
					}
				}
				r
			},
			None => {
				// The schedule's relative times count from this sync.
				self.store.set_meta(super::wallet::LAST_SYNC, &now.to_string())?;
				// D67: the re-check against the chain, then the exit steps whose
				// date has come, before the operator is asked anything, and the
				// steps again whenever one comes while it is.
				let recheck = self.recheck()?;
				steps.lap(self, "recheck");
				again = recheck.clone();
				let (home, exits) = self.exit_steps();
				steps.lap(self, "early exits");
				let mut r = super::slice::Resume::new(args, now);
				r.out.insert("recheck".into(), recheck);
				r.out.insert("early home".into(), Value::Array(home));
				r.out.insert("early exits".into(), Value::Array(exits));
				r
			},
		};
		*self.exit_watch.borrow_mut() = Some(r.watch);
		*self.exits_done.borrow_mut() = (vec![], vec![]);
		let out = self.sync_asking(&mut r, catch_up, deposits, history, budget, kept, steps);
		r.watch = self.exit_watch.borrow_mut().take().unwrap_or(now);
		*self.slice.borrow_mut() = None;
		let (h, e) = std::mem::take(&mut *self.exits_done.borrow_mut());
		for (k, v) in [("early home", h), ("early exits", e)] {
			if let Some(a) = r.out.get_mut(k).and_then(|x| x.as_array_mut()) {
				a.extend(v);
			}
		}
		let more = match out {
			Ok(more) => more,
			Err(e) => {
				let _ = self.drop_resume(&r.args);
				return Err(e);
			},
		};
		if let Some(next) = more {
			r.progressed = now;
			self.keep_resume(&r)?;
			let mut v = json!({"more": true, "next": next, "slice": r.slices, "cost_by_step": std::mem::take(&mut r.last)});
			if !r.again.is_empty() {
				v["budget_again"] = json!(std::mem::take(&mut r.again));
			}
			if !again.is_null() {
				v["recheck"] = again;
			}
			return Ok(v);
		}
		self.drop_resume(&r.args)?;
		Ok(Self::sync_answer(r, budget_ms.is_some()))
	}

	/// Runs step `name` of a pass, `at` in [`super::slice::STEPS`], unless
	/// the pass has done it, or the slice is spent and a step ran in it:
	/// `Some(answer)` when it ran (stored in `r`), `None` when it was done
	/// before; `Err(())` when the slice stops before it, or inside it.
	#[allow(clippy::too_many_arguments)]
	fn step(&mut self, r: &mut super::slice::Resume, ran: &mut usize, deadline: Option<web_time::Instant>, budget: Option<std::time::Duration>,
		steps: &mut Steps, name: &str, at: usize,
		run: impl FnOnce(&mut Self) -> Value) -> Result<(), ()>
	{
		debug_assert_eq!(super::slice::STEPS.get(at).copied(), Some(name), "step {} is not at {} in slice::STEPS", name, at);
		// A next step the pass cannot place runs the pass from its first
		// step, never past its last: each step run again finds its finished
		// items finished.
		let next = super::slice::Resume::index(&r.next).unwrap_or(0);
		if at < next {
			return Ok(());
		}
		if *ran > 0 && deadline.is_some_and(|d| web_time::Instant::now() >= d) {
			return Err(());
		}
		// Only a step cut between its items runs in the slice; another runs
		// whole, a nested loop over items included. In a pass in slices it
		// does so with no deadline too, when the slice runs the rest of the
		// pass: the items an earlier slice of the pass finished are passed
		// over, never run again and answered twice (arca #917).
		if let Some(b) = budget.filter(|_| super::slice::ITEMS.contains(&name)) {
			*self.slice.borrow_mut() = Some(super::slice::Slice { deadline, budget: b, again: false,
				done: std::mem::take(&mut r.done), ran: 0, cut: false,
				memo: std::mem::take(&mut r.memo) });
		}
		let v = run(self);
		let mut slice = self.slice.borrow_mut().take();
		if let Some(s) = slice.as_mut() {
			r.memo = std::mem::take(&mut s.memo);
			if s.again {
				r.again.push(name.to_string());
			}
		}
		steps.lap(self, name);
		if self.exits_meanwhile() {
			steps.lap(self, "exits meanwhile");
		}
		*ran += 1;
		// A step stopped inside answers in parts, one a slice: arrays joined.
		match (r.out.get_mut(name), v) {
			(Some(Value::Array(a)), Value::Array(b)) => a.extend(b),
			(_, v) => {
				r.out.insert(name.to_string(), v);
			},
		}
		match slice {
			Some(s) if s.cut => {
				r.done = s.done;
				Err(())
			},
			_ => {
				r.done.clear();
				r.next = super::slice::STEPS.get(at + 1).copied().unwrap_or(super::slice::LAST).to_string();
				Ok(())
			},
		}
	}

	/// The part of [`Self::sync`] that asks the operator, with every exit step
	/// whose date comes meanwhile taken at once ([`Self::exits_meanwhile`]):
	/// each step of the pass `r` not done yet, until the slice has spent
	/// `budget` on them (the witness's own time not counted). With `kept`, the
	/// slice resumes the pass on the tip its witness and `info` succeeded at,
	/// and takes them as the pass found them. `Some(next step)` when it
	/// stopped before the end.
	fn sync_asking(&mut self, r: &mut super::slice::Resume, catch_up: bool, with_deposits: bool, with_history: bool,
		budget: Option<std::time::Duration>, kept: bool, mut steps: Steps) -> Result<Option<String>, Error>
	{
		// The slice's budget counts from here: what came before it in this
		// call (the command's start, the re-check) is not the pass's work.
		let mut deadline = budget.map(|b| web_time::Instant::now() + b);
		// What each step cost (milliseconds, and requests of the node and of
		// the operator): `cost_by_step`, for a program that logs a slow sync;
		// the slice's re-check and early exit steps are in it already.
		let mut ran = 0usize;
		// The steps this pass has come to, in the order they come: each must
		// be the next of [`super::slice::STEPS`].
		let mut came = 0usize;
		let err = |e: Error| json!({"error": e.to_string()});
		let arr = |v: Result<Vec<Value>, Error>| v.map(Value::Array).unwrap_or_else(|e| json!({"error": e.to_string()}));
		// A step is named once, here, and placed in the pass by its name in
		// [`super::slice::STEPS`]: a name missing from it does not build, and
		// one out of its order fails at once in every build with debug
		// assertions, so a step never maps past the end and silently skips
		// every step after it (arca #927).
		macro_rules! step {
			($name:literal, $run:expr) => {
				let at = const {
					match super::slice::position($name) {
						Some(at) => at,
						None => panic!(concat!("the step `", $name, "` of sync is missing from slice::STEPS")),
					}
				};
				debug_assert_eq!(at, came, "the step `{}` of sync runs out of the order of slice::STEPS", $name);
				came = at + 1;
				if self.step(r, &mut ran, deadline, budget, &mut steps, $name, at, $run).is_err() {
					r.add_cost(steps.done());
					return Ok(Some(r.next.clone()));
				}
				// A witness that failed while the step ran ends the pass's
				// work with the operator ([`Self::pass_lost`]): what is left
				// of the pass is the wallet's own and short, and runs here, as
				// after a witness that fails at a slice's start.
				if deadline.is_some() && self.pass_stopped().is_some() {
					deadline = None;
				}
			};
		}
		// Deposits a restore left owed, before anything else: the coins it
		// took are safe with a watchtower only once they are made, and none of
		// them waits on the operator ([`super::tower::DEPOSITS_OWED`]).
		step!("owed deposits", |w: &mut Self| {
			if with_deposits && w.store.meta(super::tower::DEPOSITS_OWED).ok().flatten().is_some() { arr(w.progress_deposits()) }
			else { Value::Null }
		});
		// The witness, patiently: after a rollback of the operator's signer's
		// record the wallet does only what it does on the chain, and while no
		// witness succeeds it takes no coin and signs no spend through the
		// operator. A slice that resumes the pass on the tip its witness and
		// `info` succeeded at, while a witness stands in this process, takes
		// them as the pass found them (`kept`); any other slice takes them
		// afresh. The witness's own time is not counted in the slice's
		// budget.
		let (witness, info_failed, tries, waited) = if kept {
			(Ok(r.out.get("witness").cloned().unwrap_or(Value::Null)), None, 1, false)
		} else {
			let t = web_time::Instant::now();
			let reached = self.reach_operator();
			steps.lap(self, "witness");
			if let Some(d) = deadline.as_mut() {
				*d += t.elapsed();
			}
			// The tip they succeeded at; none once either fails, so the
			// next slice asks them again rather than take them as an
			// earlier slice found them.
			r.witnessed = if reached.0.is_ok() && reached.1.is_none() { self.tip_rechecked()? } else { None };
			reached
		};
		if self.exits_meanwhile() {
			steps.lap(self, "exits meanwhile");
		}
		let witnessed = witness.is_ok();
		let failed = witness.as_ref().err().map(|e| e.to_string());
		// A slice whose witness failed works no more with the operator, and
		// one that waited out the witness's patience for an answer (to the
		// witness or to `info`) would leave the rest of the pass to slices
		// that each wait it again: either runs the rest of the pass, as one
		// call does. Without the operator every step after is the wallet's
		// own and short, and the steps that take coins home when the
		// operator cannot be reached (`home`, D57) come in every pass. A
		// slice whose `info` alone was refused at once, its witness
		// succeeded, waited for nothing and still works with the operator:
		// it keeps its deadline, so a program's firm offer does not wait
		// behind a whole pass (arca #916).
		if failed.is_some() || waited {
			deadline = None;
		}
		let mut witness = witness.unwrap_or_else(|e| json!({"error": e.to_string()}));
		if tries > 1 {
			witness["tries"] = json!(tries);
		}
		r.out.insert("witness".into(), witness);
		let gone = self.rolled_back()?.is_some();
		let talk = witnessed && !gone;
		// From here the pass works with the operator on a witness that
		// succeeded. Each step that does so takes one again when the last is
		// older than a witness stands ([`Self::talks`]); each signature it
		// hands over takes one anew ([`Self::hand_over`]); one that fails
		// ends the pass's work with the operator ([`Self::pass_lost`]).
		self.pass_works(talk);
		let waiting = || json!({"note": "the witness of the operator's signer's record did not succeed: the wallet takes no coin and \
			signs no spend through the operator until one does"});
		// What a slice may spend of the catch-up and the history: what is left
		// of it, at most their usual second.
		let within = |deadline: Option<web_time::Instant>, most: u64| -> u64 {
			match deadline {
				Some(d) => (d.saturating_duration_since(web_time::Instant::now()).as_millis() as u64).clamp(1, most),
				None => most,
			}
		};
		// The forfeits of every round the operator holds for them, first: a
		// held round is dropped when they do not come within its window, and
		// nothing after this needs them.
		step!("held", |w: &mut Self| if w.talks(talk) { arr(w.progress_held()) } else { json!([]) });
		step!("boards", |w: &mut Self| if w.talks(talk) { arr(w.retry_boards()) } else { json!([]) });
		step!("transfers", |w: &mut Self| if w.talks(talk) { arr(w.retry_transfers()) } else { json!([]) });
		// Payments over Lightning the operator has not decided: a paid one
		// closed with its preimage, a failed one taken back.
		step!("lightning", |w: &mut Self| if w.talks(talk) { arr(w.progress_lightning()) } else { json!([]) });
		// Payments received over Lightning: a held one's participation taken
		// up as the wallet's own, a leaf the wallet holds claimed.
		step!("receives", |w: &mut Self| if w.talks(talk) { arr(w.progress_receives()) } else { json!([]) });
		step!("mailbox", |w: &mut Self| if gone || w.talks(talk) { w.mailbox().unwrap_or_else(err) } else { waiting() });
		// Locks between two holders: a held one claimed once its preimage is
		// known, one the wallet made marked paid once claimed, or refunded
		// from its timeout.
		step!("locks", |w: &mut Self| {
			let talk = w.talks(talk);
			arr(w.progress_locks(talk))
		});
		// What other stores of the mnemonic did: coins they made taken, coins
		// held here that they gave up given up here too. At most once every
		// ten minutes ([`super::restore::CATCH_UP_EVERY`]), and at every sync
		// while a coin is held out as spent elsewhere, until a catch-up
		// settles it ([`Self::spent_elsewhere`]). About a second of it a sync
		// ([`super::restore::SYNC_CATCH_UP_MS`]), less what a slice has left:
		// one that reads longer reads on at the next.
		step!("catch up", |w: &mut Self| {
			let talk = catch_up && w.talks(talk);
			if talk && !w.spent_elsewhere().map(|s| s.is_empty()).unwrap_or(true) {
				w.settle_spent_elsewhere().map(|v| v.unwrap_or(Value::Null)).unwrap_or_else(err)
			} else if talk && w.catch_up_due().unwrap_or(false) {
				w.catch_up_within(Some(within(deadline, super::restore::SYNC_CATCH_UP_MS))).map(|v| v.0).unwrap_or_else(err)
			} else { Value::Null }
		});
		// The coins a restore left to be checked after it (the wallet's
		// history): one slice of them, of about a second
		// ([`super::restore::SYNC_HISTORY_MS`]); a program that runs slices
		// of its own while nobody asks it anything finishes it sooner.
		step!("history", |w: &mut Self| if with_history && w.talks(talk) {
			w.restore_history_within(Some(within(deadline, super::restore::SYNC_HISTORY_MS))).map(|v| v.unwrap_or(Value::Null)).unwrap_or_else(err)
		} else { Value::Null });
		// Every coin kept before the wallet named its mailbox key is bound to
		// it, so that a restore from the mnemonic finds it.
		step!("bound", |w: &mut Self| if w.talks(talk) { w.bind_unbound().unwrap_or_else(err) } else { Value::Null });
		// Every coin a sweep took from the wallet, owed by the operator:
		// claimed, its repayment taken up as a participation of the wallet's.
		step!("owed", |w: &mut Self| if w.talks(talk) { arr(w.progress_owed()) } else { json!([]) });
		step!("participations", |w: &mut Self| if w.talks(talk) { arr(w.progress_participations()) } else if gone { json!([]) } else { waiting() });
		// Offline-refresh plans: each step whose round is final taken up, a
		// stopped plan cancelled.
		step!("plans", |w: &mut Self| if w.talks(talk) { arr(w.progress_plans()) } else { json!([]) });
		// Each order placed on the chain: its offboard recorded once released,
		// and unlocked by the wallet when the operator has not.
		step!("orders", |w: &mut Self| arr(w.progress_orders()));
		// Each offboard: its output recorded once released, and unlocked by
		// the wallet when the operator has not.
		step!("offboards", |w: &mut Self| arr(w.progress_offboards()));
		// Each order resting in the tree: published once its round is final
		// and its participation released; each fill the wallet sent and has
		// no answer to sent again.
		step!("resting", |w: &mut Self| if w.talks(talk) { arr(w.progress_resting()) } else { json!([]) });
		// A leaf received over Lightning that those participations brought
		// in is claimed at once.
		// Only while a witness succeeds: the operator is asked nothing about a
		// payment received while none does.
		step!("receives again", |w: &mut Self| match if w.talks(talk) { w.progress_receives() } else { Ok(vec![]) } {
			Ok(v) => Value::Array(v.into_iter().filter(|s| s["state"] == "received" || s["state"] == "failed").collect()),
			Err(_) => json!([]),
		});
		// D57: the refresh of every live coin in its refresh window, asked for
		// by the wallet itself.
		step!("refresh", |w: &mut Self| if info_failed.is_none() && w.talks(talk) { arr(w.refresh_due()) } else { json!([]) });
		step!("forfeits", |w: &mut Self| arr(w.watch_forfeits()));
		// Every live coin resting on a batch deposited with the watchtowers,
		// every deposit of a coin no longer the wallet's withdrawn: none of
		// it needs the operator. Made already when a restore left them owed.
		let owed_ran = r.out.get("owed deposits").is_some_and(|v| !v.is_null());
		step!("deposits", |w: &mut Self| {
			if !owed_ran && with_deposits { arr(w.progress_deposits()) }
			else if with_deposits { json!([]) } else { json!({"note": "left to the command deposits"}) }
		});
		// D57: a coin the wallet cannot have refreshed goes home before its
		// date, whatever the reason: every coin whose refresh has not
		// completed a day before its exit date, and after a stop every coin
		// within three days of it. Before that day nothing is taken on the
		// chain because the operator does not answer: the coins are shown
		// with their dates, and sync tries again.
		// A witness that failed while the pass ran counts as the operator not
		// reached, with what it said.
		let cannot = match (gone, failed) {
			(true, _) => None,
			(false, Some(e)) => Some(e),
			(false, None) => info_failed.map(|e| e.to_string()).or_else(|| self.pass_stopped()),
		};
		let (why, unreachable) = match (gone, cannot) {
			(true, _) => (Home::Stopped, Value::Null),
			(false, Some(e)) => {
				self.set_unreachable(Some(&e))?;
				(Home::Unreachable(e.clone()), self.unreachable_said(&e))
			},
			(false, None) => {
				self.set_unreachable(None)?;
				(Home::Answering, Value::Null)
			},
		};
		r.out.insert("unreachable".into(), unreachable);
		r.out.insert("answering".into(), json!(matches!(why, Home::Answering)));
		step!("home", |w: &mut Self| arr(w.home(true, &why)));
		step!("exits", |w: &mut Self| arr(w.progress_exits()));
		// A coin kept safe on the chain while the wallet was away, its claim
		// final: boarded back.
		step!("reboards", |w: &mut Self| if w.talks(talk) { arr(w.progress_reboards()) } else { json!([]) });
		debug_assert_eq!(came, super::slice::STEPS.len(), "a step of slice::STEPS that sync never runs");
		// A witness that failed in a step after `home` is said as well.
		if let Some(e) = self.pass_stopped().filter(|_| !gone && r.out.get("unreachable").is_none_or(|v| v.is_null())) {
			self.set_unreachable(Some(&e))?;
			r.out.insert("unreachable".into(), self.unreachable_said(&e));
			r.out.insert("answering".into(), json!(false));
		}
		// The schedule, in a slice of its own when the slice is spent.
		if ran > 0 && deadline.is_some_and(|d| web_time::Instant::now() >= d) {
			r.next = super::slice::LAST.into();
			r.add_cost(steps.done());
			return Ok(Some(r.next.clone()));
		}
		if let Ok(now) = self.now() {
			self.store.set_meta(super::wallet::LAST_EXITS, &now.to_consensus_u32().to_string())?;
		}
		// The pass is done: the schedule is not held due for it.
		self.drop_resume(&r.args)?;
		let schedule = self.sync_schedule().unwrap_or_else(|e| json!({"error": e.to_string()}));
		r.out.insert("schedule".into(), schedule);
		steps.lap(self, "schedule");
		r.add_cost(steps.done());
		Ok(None)
	}

	/// What a whole pass `r` answers, as `sync` always has; `slices` when it
	/// ran in slices.
	fn sync_answer(r: super::slice::Resume, sliced: bool) -> Value {
		let mut o = r.out;
		let mut take = |k: &str| o.remove(k).unwrap_or(Value::Null);
		let (witness, recheck, mailbox, caught_up) = (take("witness"), take("recheck"), take("mailbox"), take("catch up"));
		let (participations, forfeits, exits, schedule) = (take("participations"), take("forfeits"), take("exits"), take("schedule"));
		let (boards, transfers, history, refresh, held) = (take("boards"), take("transfers"), take("history"), take("refresh"), take("held"));
		let (mut lightning, receives, again) = (take("lightning"), take("receives"), take("receives again"));
		let (offboards, owed, deposits, owed_deposits) = (take("offboards"), take("owed"), take("deposits"), take("owed deposits"));
		let (reboards, orders, resting, plans, home) = (take("reboards"), take("orders"), take("resting"), take("plans"), take("home"));
		let locks = take("locks");
		let (unreachable, answering, bound) = (take("unreachable"), take("answering"), take("bound"));
		let (early_home, early_exits) = (take("early home"), take("early exits"));
		match (lightning.as_array_mut(), receives) {
			(Some(a), Value::Array(v)) => a.extend(v),
			(_, e @ Value::Object(_)) => lightning = e,
			_ => {},
		}
		if let (Some(a), Value::Array(v)) = (lightning.as_array_mut(), again) {
			a.extend(v);
		}
		let deposits = if owed_deposits.is_null() { deposits } else { owed_deposits };
		let join = |early: Value, later: Value| -> Value {
			match (early, later) {
				(Value::Array(mut a), Value::Array(b)) => {
					a.extend(b);
					Value::Array(a)
				},
				(Value::Array(a), later) if a.is_empty() => later,
				(early, Value::Null) => early,
				(_, later) => later,
			}
		};
		let home = join(early_home, home);
		let exits = join(early_exits, exits);
		let mut out = json!({"witness": witness, "boards": boards, "recheck": recheck, "transfers": transfers, "mailbox": mailbox,
			"caught_up": caught_up, "participations": participations, "forfeits": forfeits, "exits": exits, "schedule": schedule});
		out["cost_by_step"] = Value::Object(r.cost);
		if sliced {
			out["slices"] = json!(r.slices);
		}
		let some = |v: &Value| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty());
		if !history.is_null() {
			out["history"] = history;
		}
		for (k, v) in [("refresh", refresh), ("held", held), ("lightning", lightning), ("offboards", offboards), ("owed", owed),
			("deposits", deposits), ("reboards", reboards), ("orders", orders), ("resting", resting), ("plans", plans), ("locks", locks)]
		{
			if some(&v) {
				out[k] = v;
			}
		}
		if answering != json!(true) || some(&home) {
			out["home"] = home;
		}
		if !unreachable.is_null() {
			out["unreachable"] = unreachable;
		}
		if !bound["error"].is_null() || bound["bound"].as_u64().is_some_and(|n| n > 0)
			|| bound["not_bound"].as_array().is_some_and(|a| !a.is_empty())
		{
			out["bound"] = bound;
		}
		out
	}

	/// The decoded coin record of `leaf_id`, for people.
	pub fn record(&self, leaf_id: &str) -> Result<Value, Error> {
		let row = self.store.coin(leaf_id)?.ok_or_else(|| Error::Refused(format!("no coin {}", leaf_id)))?;
		let r = Self::record_of(&row)?;
		let detail = match &r {
			CoinRecord::Leaf { record, .. } => record.to_json().map_err(|e| Error::Refused(e.to_string()))?,
			CoinRecord::Board(b) => b.to_json().map_err(|e| Error::Refused(e.to_string()))?,
			CoinRecord::Accumulator { record, .. } => json!({"accumulator_slot": record.slot, "template": record.template.to_string(),
				"value": record.value.to_string(), "asset": record.asset.to_string()}),
			CoinRecord::Transfer(t) => json!({"inputs": t.inputs.len(), "outputs": t.outputs.len(), "index": t.index}),
			CoinRecord::Fill(f) => json!({"fill_of_order": true, "inputs": f.fill.inputs.len(), "outputs": f.fill.outputs.len(),
				"index": f.index, "partial": f.fill.partial}),
		};
		Ok(json!({"leaf_id": leaf_id, "kind": row.kind, "state": row.state, "record": hex(&row.record), "detail": detail}))
	}
}

#[cfg(test)]
mod test {
	use super::bid_share_ppm;

	#[test]
	fn a_claims_bid_grows_to_the_whole_value_at_the_timeout() {
		assert_eq!(bid_share_ppm(1_000, 2_000, 900), 0, "before the claim opens");
		assert_eq!(bid_share_ppm(1_000, 2_000, 1_000), 0, "at its opening");
		assert_eq!(bid_share_ppm(1_000, 2_000, 1_500), 250_000, "a quarter halfway");
		assert_eq!(bid_share_ppm(1_000, 2_000, 1_900), 810_000);
		assert_eq!(bid_share_ppm(1_000, 2_000, 2_000), 1_000_000, "the whole value at the timeout");
		assert_eq!(bid_share_ppm(1_000, 2_000, 9_000), 1_000_000, "and after it");
		assert_eq!(bid_share_ppm(2_000, 1_000, 900), 0, "an opening after the timeout bids nothing before the timeout");
	}
}

/// The cost of each step of a command, as [`super::command::run`] counts a
/// command's: milliseconds, and requests of the node and of the operator.
pub(crate) struct Steps {
	at: web_time::Instant,
	node: u64,
	blocks: u64,
	operator: u64,
	by: BTreeMap<String, u64>,
	op: BTreeMap<String, (u64, u64)>,
	out: serde_json::Map<String, Value>,
}

impl Steps {
	pub(crate) fn start(w: &Wallet) -> Steps {
		Steps { at: web_time::Instant::now(), node: w.chain.calls().0, blocks: w.chain.blocks_decoded(), operator: super::chain::gaps(), by: w.chain.asked_by_method(),
			op: super::chain::operator_calls(), out: serde_json::Map::new() }
	}

	/// The step `name` ends here; where it made many requests of the node one
	/// read at a time, with their methods (`alone`).
	pub(crate) fn lap(&mut self, w: &Wallet, name: &str) {
		let (node, operator, by) = (w.chain.calls().0, super::chain::gaps(), w.chain.asked_by_method());
		let mut step = json!({"ms": self.at.elapsed().as_millis() as u64, "node": node - self.node, "operator": operator - self.operator});
		// The blocks the step decoded, where it read any: a search of the
		// chain costs the processor more than its requests.
		let blocks = w.chain.blocks_decoded();
		if blocks > self.blocks {
			step["blocks"] = json!(blocks - self.blocks);
		}
		let alone = super::command::cost_by_method(&self.by, &by);
		if alone.as_object().is_some_and(|o| !o.is_empty()) {
			step["alone"] = alone;
		}
		// A step over a second says how long of it was spent waiting for the
		// operator, and on which calls.
		let op = super::chain::operator_calls();
		if step["ms"].as_u64().unwrap_or(0) >= 1000 {
			let (waited, calls) = super::chain::operator_between(&self.op, &op);
			step["operator_ms"] = json!(waited);
			step["operator_calls"] = calls;
		}
		// A part that comes more than once in a slice (the exit steps taken
		// after several steps) adds up under its one name.
		if let Some(Value::Object(was)) = self.out.get(name) {
			for (k, v) in was {
				match (v, step.get(k)) {
					(Value::Number(a), Some(Value::Number(b))) => step[k] = json!(a.as_u64().unwrap_or(0) + b.as_u64().unwrap_or(0)),
					(Value::Number(_), None) => step[k] = v.clone(),
					(Value::Object(a), _) => {
						let mut sum = a.clone();
						if let Some(Value::Object(b)) = step.get(k) {
							for (m, n) in b {
								let total = sum.get(m).and_then(Value::as_u64).unwrap_or(0) + n.as_u64().unwrap_or(0);
								sum.insert(m.clone(), json!(total));
							}
						}
						step[k] = Value::Object(sum);
					},
					_ => {},
				}
			}
		}
		self.out.insert(name.to_string(), step);
		*self = Steps { at: web_time::Instant::now(), node, blocks, operator, by, op, out: std::mem::take(&mut self.out) };
	}

	pub(crate) fn done(self) -> Value {
		Value::Object(self.out)
	}
}

struct SyncGuard<'a>(&'a mut Wallet);
impl Drop for SyncGuard<'_> {
	fn drop(&mut self) {
		*self.0.trees_read.borrow_mut() = None;
		self.0.statuses_read.borrow_mut().clear();
		self.0.pass_works(false);
	}
}
#[test]
fn sync_guard_clears_caches_on_unwind() {
	let mut wallet = super::wallet::wallet_for_tests("http://127.0.0.1:1");
	let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		let guard = SyncGuard(&mut wallet);
		*guard.0.trees_read.borrow_mut() = Some(Default::default());
		guard.0.statuses_read.borrow_mut().insert("test".into(), Value::Null);
		panic!("sync interrupted");
	}));
	assert!(result.is_err());
	assert!(wallet.trees_read.borrow().is_none());
	assert!(wallet.statuses_read.borrow().is_empty());
}
