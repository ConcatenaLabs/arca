//! 9. What a sweep took from its holders: the operator's debts for swept
//! coins ([`crate::owed`]).
//!
//! At each pass the watcher counts every sweep of its own that has become
//! final and is not counted yet: the coins it took from their holders, each
//! recorded as owed in one database transaction with the sweep. A counted
//! sweep that a rollback takes out of finality has its entries withdrawn,
//! and given back once it is final again. Then each claimed entry follows its
//! repayment participation: repaid once that is released, owed again once it
//! is void or expired.

use std::collections::{HashMap, HashSet};

use super::*;

use crate::store::NewOwed;

impl Watcher {
	/// Counts every sweep due, moves every counted one whose finality moved,
	/// and settles every claim: see the [module documentation](self).
	pub(super) async fn owed(&self) -> Result<(), WatcherError> {
		for (txid, now_final) in self.store.owed_sweeps_moved().await? {
			if self.store.set_owed_sweep(&txid, now_final).await? {
				log::warn!("watcher: sweep {} is {}: what it owes is {}", Txid::from_byte_array(txid),
					if now_final { "final again" } else { "no longer final" }, if now_final { "owed again" } else { "withdrawn meanwhile" });
			}
		}
		for (txid, token) in self.store.sweeps_to_count().await? {
			let r = self.count_sweep(&txid, &token).await;
			Self::item(&format!("the coins sweep {} took", Txid::from_byte_array(txid)), r)?;
		}
		let (repaid, again) = self.store.settle_owed().await?;
		if repaid > 0 || again > 0 {
			log::info!("watcher: owed: {} coin(s) repaid, {} owed again (their repayment void or expired)", repaid, again);
		}
		Ok(())
	}

	/// Records what `sweep`, final, took from holders: every live coin of a
	/// batch of `token` whose value a final sweep took, and every live coin
	/// resting on one through out-of-round transfers. A coin whose own output
	/// is on the chain is its holder's there, and nothing is owed for it.
	async fn count_sweep(&self, sweep: &[u8; 32], token: &[u8]) -> Result<(), WatcherError> {
		let mut seen = HashMap::new();
		let mut stack: Vec<([u8; 32], bool)> = vec![];
		let mut expiry: Option<u32> = None;
		for (round_txid, vout) in self.store.batches_of_token(token).await? {
			let Some((b, leaves)) = self.store.batch(&round_txid, vout).await? else { continue };
			let schedule = ClockSchedule::decode(&b.schedule).map_err(build("the schedule"))?;
			let first = schedule.expiries()[0].to_consensus_u32();
			expiry = Some(expiry.map_or(first, |e| e.min(first)));
			for bl in leaves {
				if self.swept_final(&bl.leaf_id, &mut seen).await? {
					// A claim leaf of a distribution nobody took up goes back to
					// its payer ([`returns`]); the coins a holder made of one are
					// the holder's.
					let claim = self.store.is_distribution(&bl.participation_id).await?;
					stack.push((bl.leaf_id, claim));
				}
			}
		}
		// Each coin is read as it stood just before its batch expired, as a
		// wallet reads a coin past its expiry: every authorisation it holds
		// was usable then.
		let Some(expiry) = expiry else { return self.record_counted(sweep, &[]).await };
		let as_of = MedianTime::from_consensus(expiry.saturating_sub(1)).map_err(build("a median time"))?;
		let policy = WalletPolicy { horizon: 0, ..self.params.taken_policy(as_of) };
		let mut visited = HashSet::new();
		let mut entries = vec![];
		let mut fees: HashMap<AssetId, crate::params::FeeSchedule> = HashMap::new();
		while let Some((leaf, claim)) = stack.pop() {
			if !visited.insert(leaf) {
				continue;
			}
			let Some(row) = self.store.leaf(&leaf).await? else { continue };
			match row.state {
				LeafState::Live if !claim => {},
				LeafState::Spent => {
					for o in self.store.transfer_outputs_of(&leaf).await? {
						stack.push((o, false));
					}
					continue;
				},
				_ => continue,
			}
			if !self.store.sightings_of(&row.script_pubkey).await?.is_empty() {
				continue;
			}
			// The coin as its record resolves; a record that does not resolve
			// (the round's bounds have changed since, say) is read from its
			// row, so one coin never keeps a sweep from being counted.
			let (owner, asset, value, owner_nonce) = match coins::resolve(&self.store, &policy, &LeafId(leaf)).await {
				Ok(c) => {
					if c.coin.leaf.htlc.is_some() || c.coin.leaf.lock.is_some() {
						log::info!("watcher: the sweep {} took htlc/lock leaf {}, which its payment's own paths settle: nothing is owed for it",
							Txid::from_byte_array(*sweep), LeafId(leaf));
						continue;
					}
					let value = match crate::channels::owner_share(&self.store, &LeafId(leaf), &c.coin.leaf).await? {
						Some((share, _)) => share,
						None => c.coin.value,
					};
					let Some(nonce) = owner_nonce_of(&c.record) else { continue };
					(c.coin.leaf.owner.serialize(), c.coin.asset, value, nonce)
				},
				Err(coins::CoinError::Store(e)) => return Err(e.into()),
				// A leaf a plan's step made whose holder never handed over its
				// unroll authorisations has no coin record: its leaf record in
				// the batch says what it is, and its row what it holds.
				Err(e) if row.record.is_empty() => {
					let Some(bl) = self.store.batch_leaf(&leaf).await? else {
						log::warn!("watcher: the sweep {} took coin {}, which has no record and is in no batch ({}): nothing is recorded \
							for it", Txid::from_byte_array(*sweep), LeafId(leaf), e);
						continue;
					};
					match unhanded_owed(&row, &bl) {
						Ok(Unhanded::Plain { owner, asset, value, nonce }) => {
							log::warn!("watcher: the sweep {} took leaf {}, whose holder never handed over its unroll authorisations: \
								owed as its row and its batch's leaf record hold it", Txid::from_byte_array(*sweep), LeafId(leaf));
							(owner, asset, value, nonce)
						},
						Ok(Unhanded::Channel { owner, asset, channel, nonce }) => {
							if channel.capacity >= row.value {
								log::warn!("watcher: the sweep {} took unhanded channel-1 leaf {} with invalid capacity {} >= value {}: \
									nothing is recorded for it", Txid::from_byte_array(*sweep), LeafId(leaf), channel.capacity, row.value);
								continue;
							}
							let (share, _) = crate::channels::owner_share_from_terms(
								&self.store, &LeafId(leaf), &channel.terms(row.value),
							).await?;
							if share > 0 {
								log::warn!("watcher: the sweep {} took unhanded channel-1 leaf {}: owed owner share {} from its row and channel state",
									Txid::from_byte_array(*sweep), LeafId(leaf), share);
							} else {
								log::info!("watcher: the sweep {} took unhanded channel-1 leaf {}: owner share is 0, nothing is owed",
									Txid::from_byte_array(*sweep), LeafId(leaf));
							}
							(owner, asset, share, nonce)
						},
						Ok(Unhanded::Htlc) => {
							log::info!("watcher: the sweep {} took leaf {}, an htlc-1 leaf with no coin record: nothing is \
								recorded for it", Txid::from_byte_array(*sweep), LeafId(leaf));
							continue;
						},
						Err(why) => {
							log::warn!("watcher: the sweep {} took leaf {}, which has no coin record and whose leaf record cannot be read \
								({}): nothing is recorded for it", Txid::from_byte_array(*sweep), LeafId(leaf), why);
							continue;
						},
					}
				},
				Err(e) => {
					let Ok(record) = CoinRecord::from_bytes(&row.record) else {
						log::warn!("watcher: the sweep {} took coin {}, whose record cannot be read ({}): nothing is recorded for it",
							Txid::from_byte_array(*sweep), LeafId(leaf), e);
						continue;
					};
					if htlc_of(&record) {
						log::warn!("watcher: the sweep {} took coin {}, whose record does not resolve ({}), an htlc-1 leaf: \
							nothing is recorded for it", Txid::from_byte_array(*sweep), LeafId(leaf), e);
						continue;
					}
					let Some(nonce) = owner_nonce_of(&record) else { continue };
					let value = if let Some(channel) = channel_of(&record) {
						if channel.capacity >= row.value {
							log::warn!("watcher: the sweep {} took channel-1 coin {} whose record does not resolve ({}) and has invalid \
								capacity {} >= value {}: nothing is recorded for it",
								Txid::from_byte_array(*sweep), LeafId(leaf), e, channel.capacity, row.value);
							continue;
						}
						let (share, _) = crate::channels::owner_share_from_terms(
							&self.store, &LeafId(leaf), &channel.terms(row.value),
						).await?;
						if share > 0 {
							log::warn!("watcher: the sweep {} took channel-1 coin {}, whose record does not resolve ({}): owed owner share {} from \
								its row and channel state", Txid::from_byte_array(*sweep), LeafId(leaf), e, share);
						} else {
							log::info!("watcher: the sweep {} took channel-1 coin {}, whose record does not resolve ({}): owner share is 0, \
								nothing is owed", Txid::from_byte_array(*sweep), LeafId(leaf), e);
						}
						share
					} else {
						log::warn!("watcher: the sweep {} took coin {}, whose record does not resolve ({}): owed as its row holds it",
							Txid::from_byte_array(*sweep), LeafId(leaf), e);
						row.value
					};
					(row.owner_key, AssetId::from_byte_array(row.asset), value, nonce)
				},
			};
			if value == 0 {
				continue;
			}
			let schedule = match fees.get(&asset) {
				Some(s) => s.clone(),
				None => {
					// Priced at the asset's rate now; with no rate yet the sweep
					// is counted at a later pass, whole.
					let s = self.params.fees(&asset).map_err(WatcherError::Build)?;
					fees.insert(asset, s.clone());
					s
				},
			};
			entries.push(NewOwed {
				leaf_id: leaf,
				owner_key: owner,
				owner_nonce,
				asset: asset.into_inner().to_byte_array(),
				value,
				fee: crate::owed::late_fee(&schedule, value),
			});
		}
		self.record_counted(sweep, &entries).await
	}

	async fn record_counted(&self, sweep: &[u8; 32], entries: &[NewOwed]) -> Result<(), WatcherError> {
		let owed: u128 = entries.iter().map(|e| (e.value - e.fee) as u128).sum();
		if let Some(n) = self.store.record_owed(sweep, entries).await? {
			log::info!("watcher: sweep {} is final: {} coin(s) it took from their holders are owed, {} atoms after the late-refresh fee",
				Txid::from_byte_array(*sweep), n, owed);
		}
		Ok(())
	}
}

#[derive(Debug, PartialEq, Eq)]
enum Unhanded {
	Plain { owner: [u8; 32], asset: AssetId, value: u64, nonce: [u8; 32] },
	Channel { owner: [u8; 32], asset: AssetId, channel: arca_covenant::channel::Channel, nonce: [u8; 32] },
	Htlc,
}

/// What a sweep owes for the batch leaf `row`, whose coin record is empty (a
/// leaf a plan's step made, its holder's unroll authorisations never handed
/// over), by its leaf record in the batch `bl`: its owner key, asset and
/// value (or channel terms for a `channel-1` leaf) as its row holds them, and
/// the owner nonce the batch names, which the holder's wallet derives the key
/// from. `Unhanded::Htlc` for an `htlc-1` leaf, whose own paths settle it; an
/// error when the leaf record cannot be read.
fn unhanded_owed(row: &crate::store::LeafRow, bl: &crate::store::BatchLeafRow) -> Result<Unhanded, String> {
	let (htlc, channel) = match bl.kind {
		arca_covenant::BatchKind::Tree => {
			let r = arca_covenant::LeafRecord::from_bytes(&bl.record).map_err(|e| e.to_string())?;
			(r.htlc.is_some(), r.channel)
		},
		arca_covenant::BatchKind::Accumulator => {
			let r = arca_covenant::AccumulatorRecord::from_bytes(&bl.record).map_err(|e| e.to_string())?;
			(r.htlc.is_some(), None)
		},
	};
	if htlc {
		return Ok(Unhanded::Htlc);
	}
	let asset = AssetId::from_byte_array(row.asset);
	if let Some(channel) = channel {
		return Ok(Unhanded::Channel { owner: row.owner_key, asset, channel, nonce: bl.owner_nonce });
	}
	Ok(Unhanded::Plain { owner: row.owner_key, asset, value: row.value, nonce: bl.owner_nonce })
}

/// Whether a coin's own leaf is an HTLC or lock leaf (`htlc-1`..`htlc-4`),
/// as its record names it.
fn htlc_of(record: &CoinRecord) -> bool {
	match record {
		CoinRecord::Leaf { record, .. } => record.htlc.is_some(),
		CoinRecord::Accumulator { record, .. } => record.htlc.is_some(),
		CoinRecord::Transfer(t) => t.leaf.htlc.is_some() || t.leaf.lock.is_some(),
		CoinRecord::Fill(_) | CoinRecord::Board(_) => false,
	}
}

/// The channel descriptor of a `channel-1` leaf, as its record names it.
fn channel_of(record: &CoinRecord) -> Option<arca_covenant::channel::Channel> {
	match record {
		CoinRecord::Leaf { record, .. } => record.channel,
		CoinRecord::Transfer(_) | CoinRecord::Board(_) | CoinRecord::Fill(_) | CoinRecord::Accumulator { .. } => None,
	}
}

/// The nonce a coin's owner key comes from, as its record names it.
fn owner_nonce_of(record: &CoinRecord) -> Option<[u8; 32]> {
	match record {
		CoinRecord::Leaf { record, .. } => Some(record.owner_nonce),
		CoinRecord::Accumulator { record, .. } => Some(record.owner_nonce),
		CoinRecord::Transfer(t) => Some(t.leaf.owner_nonce),
		CoinRecord::Fill(f) => Some(f.leaf.owner_nonce()),
		CoinRecord::Board(b) => Some(b.owner_nonce),
	}
}

#[cfg(test)]
mod tests {
	use elements::hashes::Hash;
	use elements::secp256k1_zkp::{Keypair, Secp256k1};
	use elements::{AssetId, BlockHash};

	use arca_covenant::channel::Channel;
	use arca_covenant::htlc::{HtlcDirection, HtlcTerms};
	use arca_covenant::{BatchKind, Chain, ClockSchedule, LeafSpec, MedianTime, RelativeTime, ReserveRule, Template, Tree, TreeParams};

	use super::{channel_of, unhanded_owed, Unhanded};
	use crate::store::{BatchLeafRow, LeafKind, LeafRow, LeafState};

	/// The record of a leaf of `template` (with `htlc` or `channel` terms)
	/// under the owner nonce `[n; 32]`, as its batch holds it.
	fn leaf_record(template: Template, htlc: Option<HtlcTerms>, channel: Option<Channel>, n: u8) -> Vec<u8> {
		let secp = Secp256k1::new();
		let key = |s: u8| Keypair::from_seckey_slice(&secp, &[s; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let params = TreeParams {
			asset, chain: Chain::new(BlockHash::from_byte_array([7; 32])), schedule: ClockSchedule::never(key(1)), burn: false,
			delegated_reclaim: false, radix: 4, reserve: ReserveRule::Fixed { node: 10, entry: 10 }, min_leaf: 100,
		};
		let spec = |template, owner: u8, htlc, channel| LeafSpec {
			template, owner: key(owner), value: 1_000, owner_nonce: [owner; 32], operator_nonce: [owner ^ 0xff; 32],
			exit_delay: RelativeTime::from_units(10).unwrap(), unlock_hash: [owner ^ 0x33; 32], htlc, order: None, landing: None, channel,
			claim: None,
		};
		let leaves = vec![spec(template, n, htlc, channel), spec(Template::Vtxo1, n + 1, None, None)];
		Tree::build(params, &leaves).unwrap().record(0).to_bytes().unwrap()
	}

	/// A leaf a plan's step made, its coin record empty (its holder never
	/// handed over its unroll authorisations), and its batch's record of it.
	fn unhanded(record: Vec<u8>, n: u8) -> (LeafRow, BatchLeafRow) {
		let row = LeafRow {
			leaf_id: [0xaa; 32], kind: LeafKind::Batch, asset: [9; 32], value: 1_000, owner_key: [n; 32], script_pubkey: vec![0x51], hops: 0,
			record: vec![], state: LeafState::Live, spent_by: None,
		};
		let bl = BatchLeafRow {
			leaf_id: [0xaa; 32], round_id: 1, vout: 0, idx: 0, participation_id: [0xbb; 32], output_idx: 0, attempt: 0,
			template: "vtxo-1".into(), owner_key: [n; 32], owner_nonce: [n; 32], operator_nonce: [n ^ 0xff; 32], exit_delay_units: 10,
			value: 1_000, unlock_hash: [n ^ 0x33; 32], record, kind: BatchKind::Tree,
		};
		(row, bl)
	}

	/// A swept leaf with no coin record is owed to its holder by its row and
	/// its batch's owner nonce (carrying channel terms for a `channel-1` leaf so
	/// the owner's share at sweep time is repaid), unless its leaf record is an
	/// `htlc-1` leaf, which its payment's own paths settle.
	#[test]
	fn a_swept_leaf_its_holder_never_took_up_is_owed_by_its_batch_record() {
		let (row, bl) = unhanded(leaf_record(Template::Vtxo1, None, None, 0x21), 0x21);
		assert_eq!(
			unhanded_owed(&row, &bl),
			Ok(Unhanded::Plain {
				owner: [0x21; 32],
				asset: AssetId::from_byte_array([9; 32]),
				value: 1_000,
				nonce: [0x21; 32],
			}),
		);

		let htlc = HtlcTerms {
			direction: HtlcDirection::Send, payment_hash: [5; 32], timeout: MedianTime::from_consensus(1_900_000_000).unwrap(),
			operator_delay: RelativeTime::from_units(1).unwrap(),
		};
		let (row, bl) = unhanded(leaf_record(Template::Htlc1, Some(htlc), None, 0x22), 0x22);
		assert_eq!(unhanded_owed(&row, &bl), Ok(Unhanded::Htlc), "an htlc-1 leaf: its payment's own paths settle it");

		let channel = Channel { capacity: 400, window: RelativeTime::from_units(254).unwrap() };
		let rec_bytes = leaf_record(Template::Channel1, None, Some(channel), 0x23);
		let (row, bl) = unhanded(rec_bytes.clone(), 0x23);
		assert_eq!(
			unhanded_owed(&row, &bl),
			Ok(Unhanded::Channel {
				owner: [0x23; 32],
				asset: AssetId::from_byte_array([9; 32]),
				channel,
				nonce: [0x23; 32],
			}),
			"a channel-1 leaf carries its channel terms so its owner share is owed",
		);
		let leaf_rec = arca_covenant::LeafRecord::from_bytes(&rec_bytes).unwrap();
		let coin_rec = arca_covenant::CoinRecord::Leaf {
			record: leaf_rec,
			preimage: [1; 32],
			auths: vec![],
		};
		assert_eq!(channel_of(&coin_rec), Some(channel));

		let (row, mut bl) = unhanded(leaf_record(Template::Vtxo1, None, None, 0x24), 0x24);
		bl.record = vec![0xff; 3];
		assert!(unhanded_owed(&row, &bl).is_err(), "a leaf record that cannot be read");
	}
}
