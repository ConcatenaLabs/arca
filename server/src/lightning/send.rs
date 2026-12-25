//! Paying an invoice out of the tree (`lightning_send`).
//!
//! A wallet pays a BOLT11 invoice in asset A out of its coins in A. It gives
//! the coins up, through checkpoints and a reassignment as in any transfer,
//! into an `htlc-1` leaf ([`arca_covenant::htlc`]) of its own key, locked to
//! the invoice's payment hash (direction `send`: the operator claims with the
//! preimage after its delay, the owner refunds after the timeout and the
//! leaf's exit delay), and change. The operator co-signs only when:
//!
//! - the invoice names asset A (SeqLN's `a` field), the asset of every coin
//!   given up and of every output: a coin in one asset never pays an invoice
//!   in another, and the payment goes through A's node and no other;
//! - A's node is up, decodes the invoice as valid and unexpired, for an
//!   amount, and the payment hash is the leaf's; the hash is no unlock hash of
//!   a participation, whose preimage the operator hands out, and no other
//!   payment's;
//! - the leaf holds exactly the invoice's amount and the operator's fee for
//!   it in A (`lightning_ppm`, `lightning_base`), its operator delay is the
//!   one the operator publishes, its exit delay at least the owner's least,
//!   and its timeout lies between `send_timeout_seconds` and twice that past
//!   the chain's median time;
//! - and every rule of a transfer holds ([`crate::cosign`]).
//!
//! An invoice the operator made itself, for a payment into its tree, is paid
//! inside the operator instead ([`crate::lightning::receive::Receives::take_internal`]):
//! the leaf's timeout must leave the receiver's leaf its least lock, the gap
//! before it, and the payment into the tree decides the payment out of it.
//!
//! It then records the payment, `paying`, and pays the invoice through A's
//! node, spending on routing at most its fee, and resolving before the
//! leaf's timeout. The node's answer decides it: `paid` with the preimage,
//! which proves the payment and makes the leaf the operator's (it co-signs
//! no spend of it back, and claims it with the preimage should it come
//! on-chain); or `failed` once no part of the payment is pending on the
//! node, after which the operator co-signs the leaf back to its owner, a new
//! leaf through its collaborative path. A payment whose answer is not known
//! is asked about again, and paid again only when the node never started it;
//! one whose every part failed before this run is called failed only once a
//! `pay` an earlier run started can no longer try another route, however
//! near the leaf's timeout is. The leaf's refund path is the owner's when
//! the operator does neither.
//!
//! The transfer is co-signed before the payment is recorded. A server that
//! stops between the two holds a co-signed `htlc-1` coin and no payment for
//! it: the same request again is then no new payment, and is recorded and
//! paid whatever has changed since, as one already recorded is answered, so
//! the coin does not wait for its refund on the chain.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use elements::AssetId;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use arca_covenant::{HtlcDirection, MedianTime, RelativeTime};

use crate::cosign::{CosignError, Cosigned, Cosigner, TransferRequest};
use crate::lightning::cln::ClnError;
use crate::lightning::{Gateway, Leg, LegRefusal};
use crate::params::Params;
use crate::store::{SendRow, SendState, Store, StoreError};

/// The operator's terms for an `htlc-1` leaf of a payment out of the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendConfig {
	/// The relative delay on the operator's claim.
	pub operator_delay: RelativeTime,
	/// The least exit delay the leaf takes: the owner's refund waits this long
	/// after the leaf is on-chain, the operator's time to claim first.
	pub owner_delay: RelativeTime,
	/// How far past the chain's median time the leaf's timeout lies, at
	/// least; at most twice that.
	pub timeout_seconds: u32,
	/// The chain's block interval, to bound the payment's lock times.
	pub block_seconds: u32,
	/// How long one payment attempt runs.
	pub retry_seconds: u32,
	/// The longest stall of the chain a payment is safe through, in seconds.
	pub stall_margin_seconds: u32,
}

/// The most blocks a payment's lock times may add up to when its leaf times
/// out at `t` (a median time) and the chain's median time is `now`: the time
/// left less `margin`, halved, in blocks of `block` seconds. The leaf times
/// out in median time and the lock times count blocks, which a stall
/// separates: while no block comes neither moves, and the first blocks after
/// it carry the clock, so the median time leaps the whole stall in a few
/// blocks. With the bound, the payment resolves before the leaf's timeout
/// through a stall of up to `margin`, the chain running at half its pace
/// besides.
pub fn lock_bound(t: u32, now: u32, block: u32, margin: u32) -> u32 {
	t.saturating_sub(now).saturating_sub(margin) / 2 / block.max(1)
}

/// A request to pay `invoice` with `transfer`, whose outputs make the
/// `htlc-1` leaf and the change.
#[derive(Debug, Clone)]
pub struct SendRequest {
	pub invoice: String,
	pub transfer: TransferRequest,
}

/// What the operator answers: the co-signed transfer and the payment.
#[derive(Debug, Clone)]
pub struct Sent {
	pub cosigned: Cosigned,
	pub payment: SendRow,
}

/// Why a payment was refused.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
	#[error("{0}")]
	Malformed(String),
	#[error(transparent)]
	Leg(#[from] LegRefusal),
	/// The invoice does not decode, is expired, names no amount or another
	/// asset than the coins'.
	#[error("{0}")]
	Invoice(String),
	/// The `htlc-1` leaf's terms are not the operator's.
	#[error("{0}")]
	Htlc(String),
	#[error("{0}")]
	Fee(String),
	#[error("{0}")]
	InUse(String),
	/// Above the operator's limit on one payment over its node.
	#[error("{0}")]
	OverLimit(String),
	#[error(transparent)]
	Cosign(#[from] CosignError),
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error("the server has not followed the chain yet")]
	NotSynced,
	#[error("no payment for hash {0} is known")]
	Unknown(String),
	/// A release of a payment that is not `paid`: before its outcome is
	/// known the release would end the sender's refund.
	#[error("payment {0} is {1}: its sender releases its leaf's nodes once it is paid")]
	NotPaid(String, &'static str),
	#[error("round {0} is not a final round of this operator: a release names one")]
	RoundNotFinal(String),
	#[error("the payment's htlc-1 coin rests on no lowest node with RECLAIM-D whose children hash is {0}")]
	NotOnNode(String),
	#[error("the release of node {0} is not the payment's htlc-1 key's signature over that node's release naming the round")]
	BadRelease(String),
}

impl SendError {
	pub fn code(&self) -> &'static str {
		match self {
			SendError::Store(e) if e.is_busy() => "busy",
			SendError::Malformed(_) => "malformed",
			SendError::Leg(l) => l.code(),
			SendError::Invoice(_) => "invoice",
			SendError::Htlc(_) => "htlc",
			SendError::Fee(_) => "fee",
			SendError::InUse(_) => "in_use",
			SendError::OverLimit(_) => "out_of_bounds",
			SendError::Cosign(c) => c.code(),
			SendError::Store(_) => "internal",
			SendError::NotSynced => "not_synced",
			SendError::Unknown(_) => "unknown_payment",
			SendError::NotPaid(..) => "release_early",
			SendError::RoundNotFinal(_) => "round_not_final",
			SendError::NotOnNode(_) => "not_on_node",
			SendError::BadRelease(_) => "bad_signature",
		}
	}
}

/// What A's node says of an invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
	pub payment_hash: [u8; 32],
	pub amount_msat: u64,
	pub asset: Option<String>,
	pub created_at: u64,
	pub expiry: u64,
	/// The lock time, in blocks, the payee takes on the last hop at least.
	pub min_final_cltv: u64,
}

/// Asks `leg`'s node to decode `invoice`, and refuses one it does not take
/// as a valid BOLT11 invoice.
pub async fn decode(leg: &Leg, invoice: &str) -> Result<Decoded, SendError> {
	let d = leg.cln.call("decode", json!({ "string": invoice }), Duration::from_secs(10)).await.map_err(|e| match e {
		ClnError::Rpc { message, .. } => SendError::Invoice(format!("the invoice does not decode: {}", message)),
		other => SendError::Leg(crate::lightning::node_error(leg, &other)),
	})?;
	if d["valid"].as_bool() != Some(true) || d["type"].as_str() != Some("bolt11 invoice") {
		return Err(SendError::Invoice(format!("{} does not take the invoice as a valid BOLT11 invoice", leg.name())));
	}
	// The node decodes an invoice of any network; it is paid only on the
	// node's own. A Bitcoin invoice is paid in native BTC, never from a
	// Sequentia leaf.
	if let crate::lightning::LegState::Up(view) = leg.state() {
		let currency = d["currency"].as_str().unwrap_or("");
		if Some(currency) != currency_of(&view.network) {
			return Err(SendError::Invoice(format!("the invoice is for currency {:?}, and {} runs on {}: an invoice is paid on its own \
				network, and a Bitcoin invoice in native BTC, never from a Sequentia leaf", currency, leg.name(), view.network)));
		}
	}
	let payment_hash = d["payment_hash"].as_str().and_then(|h| crate::signer::unhex32(h).ok())
		.ok_or_else(|| SendError::Invoice("the invoice names no payment hash".into()))?;
	let amount_msat = d["amount_msat"].as_u64().ok_or_else(|| SendError::Invoice("the invoice names no amount: an invoice paid \
		out of the tree names what it asks".into()))?;
	Ok(Decoded {
		payment_hash, amount_msat, asset: d["asset"].as_str().map(|a| a.to_lowercase()),
		created_at: d["created_at"].as_u64().unwrap_or(0), expiry: d["expiry"].as_u64().unwrap_or(3600),
		min_final_cltv: d["min_final_cltv_expiry"].as_u64().unwrap_or(18),
	})
}

/// The BOLT11 currency of a Sequentia network, as SeqLN writes it.
pub fn currency_of(network: &str) -> Option<&'static str> {
	match network {
		"sequentia" => Some("sqt"),
		"sequentia-testnet" => Some("tsqt"),
		"sequentia-regtest" => Some("sqrt"),
		_ => None,
	}
}

/// See the [module documentation](self).
pub struct Sends {
	store: Store,
	params: Arc<Params>,
	gateway: Arc<Gateway>,
	cosigner: Arc<Cosigner>,
	config: SendConfig,
	/// The payments a task is paying now.
	running: Mutex<HashSet<[u8; 32]>>,
	/// Held from the look for a payment of a hash to its record, so two
	/// transfers locked to one hash are never both co-signed.
	gate: Mutex<()>,
	/// The payments into the tree, which settle a payment of the operator's
	/// own invoice inside the operator.
	receives: std::sync::OnceLock<Arc<crate::lightning::receive::Receives>>,
}

fn unix_now() -> u64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Sends {
	pub fn new(store: Store, params: Arc<Params>, gateway: Arc<Gateway>, cosigner: Arc<Cosigner>, config: SendConfig) -> Arc<Sends> {
		Arc::new(Sends { store, params, gateway, cosigner, config, running: Mutex::new(HashSet::new()), gate: Mutex::new(()),
			receives: std::sync::OnceLock::new() })
	}

	/// Names the payments into the tree, once both are made.
	pub fn set_receives(&self, receives: Arc<crate::lightning::receive::Receives>) {
		let _ = self.receives.set(receives);
	}

	/// The payment into the tree whose invoice is `invoice`, if the operator
	/// made it: paid inside the operator.
	async fn own(&self, invoice: &str, hash: &[u8; 32]) -> Result<Option<crate::store::ReceiveRow>, StoreError> {
		match self.receives.get() {
			Some(r) => r.own_invoice(invoice, hash).await,
			None => Ok(None),
		}
	}

	pub fn config(&self) -> &SendConfig {
		&self.config
	}

	async fn now(&self) -> Result<MedianTime, SendError> {
		let tip = self.store.tip_block().await?.ok_or(SendError::NotSynced)?;
		MedianTime::from_consensus(tip.median_time as u32).map_err(|e| SendError::Malformed(e.to_string()))
	}

	/// Takes `req`: see the [module documentation](self). A request repeated
	/// byte for byte is answered as it was.
	pub async fn send(self: &Arc<Self>, req: &SendRequest) -> Result<Sent, SendError> {
		let outs = &req.transfer.outputs;
		let htlcs: Vec<usize> = (0..outs.len()).filter(|j| outs[*j].leaf.htlc.is_some()).collect();
		let [j] = htlcs[..] else {
			return Err(SendError::Malformed(format!("a payment over Lightning makes one htlc-1 leaf; this makes {}", htlcs.len())));
		};
		let out = &outs[j];
		let terms = out.leaf.htlc.expect("an htlc output");
		// A request repeated byte for byte gets the answer it got, whatever
		// has changed since (the invoice expired, the fees, the node): the
		// operator co-signed it already, and a wallet whose answer was lost
		// asks again.
		let transfer_id = req.transfer.hash();
		if let Some(r) = self.store.send(&terms.payment_hash).await? {
			if r.transfer_id == transfer_id {
				let cosigned = self.cosigner.cosign_htlc(&req.transfer).await?;
				return Ok(Sent { cosigned, payment: r });
			}
		}
		// A transfer co-signed whose payment is not recorded: the server
		// stopped between the two. The coins are given up already, so nothing
		// of what a new payment is held to now (its holder's freeze, the
		// invoice's expiry, the timeout's window, the limit) refuses it.
		let cosigned = self.store.transfer(&transfer_id).await?.is_some_and(|t| t.signed);
		// A coin whose holder is frozen is refused before anything else
		// about the payment.
		if !cosigned {
			let given: Vec<(arca_covenant::LeafId, Option<arca_covenant::LockSpend>)> =
				req.transfer.inputs.iter().map(|i| (i.leaf_id, i.lock)).collect();
			self.cosigner.gate_inputs(&given).await?;
		}
		if terms.direction != HtlcDirection::Send {
			return Err(SendError::Htlc("the htlc-1 leaf of a payment out of the tree is one the operator claims (direction send)".into()));
		}
		let asset = out.asset;
		// One asset: every output, and every coin given up.
		if let Some(o) = outs.iter().find(|o| o.asset != asset) {
			return Err(SendError::Invoice(format!("an output is in asset {}, and the htlc-1 leaf in asset {}: a payment over Lightning \
				moves one asset", o.asset, asset)));
		}
		for i in &req.transfer.inputs {
			if let Some(row) = self.store.leaf(&i.leaf_id.0).await? {
				let a = AssetId::from_byte_array(row.asset);
				if a != asset {
					return Err(SendError::Invoice(format!("coin {} is in asset {}, and the payment in asset {}: a coin in one asset \
						never pays an invoice in another", i.leaf_id, a, asset)));
				}
			}
		}
		let leg = self.gateway.leg(&asset, self.params.assets.contains(&asset))?;
		let inv = decode(&leg, &req.invoice).await?;
		match &inv.asset {
			Some(a) if *a == asset.to_string() => {},
			Some(a) => return Err(SendError::Invoice(format!("the invoice is to be paid in asset {}, and the coins given up are in asset \
				{}: a coin in one asset never pays an invoice in another", a, asset))),
			None => return Err(SendError::Invoice("the invoice names no asset: on Sequentia an invoice names the asset it is paid in".into())),
		}
		if !cosigned && inv.created_at.saturating_add(inv.expiry) <= unix_now() + 60 {
			return Err(SendError::Invoice("the invoice has expired, or expires within a minute".into()));
		}
		if inv.payment_hash != terms.payment_hash {
			return Err(SendError::Htlc("the htlc-1 leaf is locked to another hash than the invoice's payment hash".into()));
		}
		if inv.amount_msat % 1000 != 0 {
			return Err(SendError::Invoice(format!("the invoice asks {} msat, which is not a whole number of atoms", inv.amount_msat)));
		}
		let amount = inv.amount_msat / 1000;
		let fee = if cosigned {
			out.value.checked_sub(amount).ok_or_else(|| SendError::Fee(format!(
				"the co-signed htlc-1 leaf holds {} of asset {}, less than the invoice's {}",
				out.value, asset, amount)))?
		} else {
			let fee = self.params.fees(&asset).map_err(SendError::Fee)?.lightning(amount);
			if out.value != amount.saturating_add(fee) {
				return Err(SendError::Fee(format!("the htlc-1 leaf holds {} of asset {}; the invoice asks {} and the operator's fee for it \
					is {} (its schedule in the asset), so the leaf holds {}", out.value, asset, amount, fee, amount + fee)));
			}
			if terms.operator_delay != self.config.operator_delay {
				return Err(SendError::Htlc(format!("the htlc-1 leaf's operator delay is {} units; the operator's is {}",
					terms.operator_delay.units(), self.config.operator_delay.units())));
			}
			if out.leaf.exit_delay < self.config.owner_delay {
				return Err(SendError::Htlc(format!("the htlc-1 leaf's exit delay is {} units; the operator takes {} at least, its time to \
					claim before the owner's refund", out.leaf.exit_delay.units(), self.config.owner_delay.units())));
			}
			fee
		};
		let now = self.now().await?.to_consensus_u32();
		let t = terms.timeout.to_consensus_u32();
		let _gate = self.gate.lock().await;
		let recorded = self.store.send(&terms.payment_hash).await?;
		match standing(recorded.as_ref(), cosigned, &transfer_id)? {
			Standing::Recorded | Standing::Cosigned => {},
			Standing::New => {
				check_timeout(&self.config, t, now)?;
				// The operator's own invoice is paid inside the operator, with
				// no lock time on any channel: its receive must take it.
				match self.own(&req.invoice, &terms.payment_hash).await? {
					Some(r) => {
						let receives = self.receives.get().expect("set with the receive");
						if let Err((code, why)) = receives.check_internal(&r, t).await {
							return Err(match code {
								"in_use" => SendError::InUse(why),
								"invoice" => SendError::Invoice(why),
								"not_synced" => SendError::NotSynced,
								_ => SendError::Htlc(why),
							});
						}
					},
					None => {
						// Over the operator's channels, which every holder and
						// every swap shares: one payment takes its share only.
						let max = leg.max_payment().send;
						if amount > max {
							let l = leg.limit();
							return Err(SendError::OverLimit(format!("the invoice asks {} of asset {}, above the most one payment over \
								Lightning may move out of the tree here now, {}: {} ppm of what the operator's node can send{}. Pay it on \
								the chain instead", amount, asset, max, l.share_ppm,
								if l.reserve > 0 { format!(", less {} kept for swaps", l.reserve) } else { String::new() })));
						}
						let room = lock_bound(t, now, self.config.block_seconds, self.config.stall_margin_seconds);
						if inv.min_final_cltv > room as u64 {
							return Err(SendError::Invoice(format!("the invoice takes a final lock time of {} blocks; a payment whose leaf times \
								out at {} locks for at most {} blocks", inv.min_final_cltv, t, room)));
						}
					},
				}
				if self.store.is_unlock_hash(&terms.payment_hash).await? {
					return Err(SendError::Htlc("the payment hash is an unlock hash of the operator's: a payment never takes one".into()));
				}
			},
		}
		let cosigned = self.cosigner.cosign_htlc(&req.transfer).await?;
		let leaf_id = cosigned.outputs[j].0;
		let payment = self.store.record_send(&SendRow {
			payment_hash: terms.payment_hash, asset: asset.into_inner().to_byte_array(), invoice: req.invoice.clone(), amount, fee,
			transfer_id, htlc_leaf_id: leaf_id.0, state: SendState::Paying, preimage: None, reason: None,
			retry_seconds: Some(self.config.retry_seconds),
		}).await?;
		if payment.state == SendState::Paying {
			self.start(payment.clone()).await;
		}
		Ok(Sent { cosigned, payment })
	}

	/// The payment for `hash`.
	pub async fn status(&self, hash: &[u8; 32]) -> Result<Option<SendRow>, StoreError> {
		self.store.send(hash).await
	}

	/// Pays every payment still `paying` that no task pays, every few
	/// seconds: at a start, those an earlier run left.
	pub fn spawn(self: &Arc<Self>) -> JoinHandle<()> {
		let me = self.clone();
		tokio::spawn(async move {
			loop {
				match me.store.sends_paying().await {
					Ok(rows) => {
						for r in rows {
							me.start(r).await;
						}
					},
					Err(e) => log::warn!("lightning: the payments being paid: {}", e),
				}
				tokio::time::sleep(Duration::from_secs(5)).await;
			}
		})
	}

	async fn start(self: &Arc<Self>, row: SendRow) {
		if !self.running.lock().await.insert(row.payment_hash) {
			return;
		}
		let me = self.clone();
		tokio::spawn(async move {
			let hash = row.payment_hash;
			if let Err(e) = me.pay(&row).await {
				log::warn!("lightning: payment {}: {}", crate::signer::hex(&hash), e);
			}
			me.running.lock().await.remove(&hash);
		});
	}

	/// What A's node holds of the payment for `hash`: complete with its
	/// preimage, pending, failed in every part (with when the first part
	/// started), or never started.
	async fn on_node(&self, leg: &Leg, hash: &[u8; 32]) -> Result<NodeView, ClnError> {
		let r = leg.cln.call("listsendpays", json!({ "payment_hash": crate::signer::hex(hash) }), Duration::from_secs(30)).await?;
		let parts = r["payments"].as_array().cloned().unwrap_or_default();
		if let Some(p) = parts.iter().find(|p| p["status"] == "complete") {
			if let Some(pre) = p["payment_preimage"].as_str().and_then(|h| crate::signer::unhex32(h).ok()) {
				return Ok(NodeView::Complete(pre));
			}
		}
		if parts.iter().any(|p| p["status"] == "pending") {
			return Ok(NodeView::Pending);
		}
		let started = parts.iter().filter_map(|p| p["created_at"].as_u64()).min();
		Ok(if parts.is_empty() { NodeView::Never } else { NodeView::Failed(started) })
	}

	/// Pays `row` through its asset's node, or learns how the payment it
	/// started before went, and decides it.
	async fn pay(&self, row: &SendRow) -> Result<(), String> {
		let asset = AssetId::from_byte_array(row.asset);
		let leg = self.gateway.leg(&asset, true).map_err(|e| e.to_string())?;
		let hash = row.payment_hash;
		// The leaf's timeout bounds the payment's lock times: it resolves,
		// one way or the other, well before the owner's refund could open.
		let t = self.store.leaf(&row.htlc_leaf_id).await.map_err(|e| e.to_string())?
			.and_then(|l| arca_covenant::CoinRecord::from_bytes(&l.record).ok())
			.and_then(|r| match r { arca_covenant::CoinRecord::Transfer(t) => t.leaf.htlc.map(|h| h.timeout.to_consensus_u32()), _ => None })
			.ok_or("the htlc-1 coin of the payment is not known")?;
		let now = self.now().await.map_err(|e| e.to_string())?.to_consensus_u32();
		// The operator's own invoice: held by its payment into the tree, which
		// decides it; never paid through the node.
		if let Some(r) = self.own(&row.invoice, &hash).await.map_err(|e| e.to_string())? {
			if r.held_by_send {
				return Ok(());
			}
			let receives = self.receives.get().expect("set with the receive");
			return match receives.take_internal(row, t).await.map_err(|e| e.to_string())? {
				crate::lightning::receive::Internal::Taken => Ok(()),
				crate::lightning::receive::Internal::Wait(why) if now.saturating_add(self.config.stall_margin_seconds) >= t => {
					self.decide(&hash, None, Some(&format!("the leaf's timeout is within the operator's stall margin and the payment into \
						the tree it pays is not held: {}", why))).await
				},
				crate::lightning::receive::Internal::Wait(why) => Err(why),
				crate::lightning::receive::Internal::Refused { why, .. } => self.decide(&hash, None, Some(&why)).await,
			};
		}
		// Within the stall margin of the leaf's timeout the payment is decided
		// as soon as the node can say: claimed with the preimage at once, or
		// failed when it was never started, so the leaf goes back to its
		// owner, or is the operator's, before the owner's refund could open.
		let near = now.saturating_add(self.config.stall_margin_seconds) >= t;
		let persisted_retry = row.retry_seconds.unwrap_or(self.config.retry_seconds);
		match next_step(self.on_node(&leg, &hash).await.map_err(|e| e.to_string())?, near, unix_now(), persisted_retry) {
			Step::Paid(pre) => return self.decide(&hash, Some(&pre), None).await,
			Step::Wait => return Ok(()),
			Step::Failed(why) => return self.decide(&hash, None, Some(why)).await,
			Step::Pay => {},
		}
		self.store.set_send_retry_seconds(&hash, self.config.retry_seconds).await.map_err(|e| e.to_string())?;
		let maxdelay = lock_bound(t, now, self.config.block_seconds, self.config.stall_margin_seconds).max(1);
		let params = json!({
			"bolt11": row.invoice,
			"maxfee": row.fee.saturating_mul(1000),
			"maxdelay": maxdelay,
			"retry_for": self.config.retry_seconds,
		});
		log::info!("lightning: paying {} atoms of asset {} for hash {} through {} (routing at most {} atoms, lock times within {} \
			blocks)", row.amount, asset, crate::signer::hex(&hash), leg.name(), row.fee, maxdelay);
		let wait = Duration::from_secs(retry_window(self.config.retry_seconds));
		match leg.cln.call("pay", params, wait).await {
			Ok(r) if r["status"] == "complete" => {
				let pre = r["payment_preimage"].as_str().and_then(|h| crate::signer::unhex32(h).ok())
					.ok_or("the node said complete with no preimage")?;
				self.decide(&hash, Some(&pre), None).await
			},
			Ok(r) => Err(format!("the node answered {}", r)),
			Err(e) => {
				// Decided only by what the node holds: a part still pending
				// may complete yet.
				match self.on_node(&leg, &hash).await.map_err(|e| e.to_string())? {
					NodeView::Complete(pre) => self.decide(&hash, Some(&pre), None).await,
					NodeView::Pending => Ok(()),
					NodeView::Failed(_) | NodeView::Never if e.answered() => self.decide(&hash, None, Some(&e.to_string())).await,
					_ => Err(e.to_string()),
				}
			},
		}
	}

	async fn decide(&self, hash: &[u8; 32], preimage: Option<&[u8; 32]>, reason: Option<&str>) -> Result<(), String> {
		if let Some(p) = preimage {
			if arca_covenant::script::sha256(p) != *hash {
				return Err("the node gave a preimage of another hash".into());
			}
		}
		if self.store.decide_send(hash, preimage, reason).await.map_err(|e| e.to_string())? {
			match preimage {
				Some(_) => log::info!("lightning: payment {} paid", crate::signer::hex(hash)),
				None => log::info!("lightning: payment {} failed: {}", crate::signer::hex(hash), reason.unwrap_or("")),
			}
		}
		Ok(())
	}
}

/// What the sender of a paid payment signs its releases over
/// ([`arca_covenant::Release::for_paid_send`]).
#[derive(Debug, Clone)]
pub struct ReleaseTerms {
	pub payment: SendRow,
	/// The lowest nodes with RECLAIM-D its `htlc-1` coin rests on.
	pub nodes: Vec<[u8; 32]>,
	/// The latest final round, which the releases name; `None` before any.
	pub round: Option<crate::store::RoundRow>,
	/// The nodes whose release is recorded, naming a round that is final.
	pub released: Vec<[u8; 32]>,
}

impl Sends {
	/// The paid payment `hash`, and its `htlc-1` coin as the server checks
	/// coins.
	async fn paid(&self, hash: &[u8; 32]) -> Result<(SendRow, arca_covenant::ValidCoin), SendError> {
		let row = self.store.send(hash).await?.ok_or_else(|| SendError::Unknown(crate::signer::hex(hash)))?;
		if row.state != SendState::Paid {
			return Err(SendError::NotPaid(crate::signer::hex(hash), row.state.name()));
		}
		let now = self.now().await?;
		let policy = arca_covenant::WalletPolicy { horizon: 0, ..self.params.taken_policy(now) };
		let coin = crate::coins::resolve(&self.store, &policy, &arca_covenant::LeafId(row.htlc_leaf_id)).await
			.map_err(|e| SendError::Cosign(e.into()))?;
		Ok((row, coin.coin))
	}

	/// What the sender of the paid payment `hash` signs: one release of each
	/// lowest node with RECLAIM-D its `htlc-1` coin rests on, naming the
	/// latest final round, and which of them the server holds already.
	pub async fn release_terms(&self, hash: &[u8; 32]) -> Result<ReleaseTerms, SendError> {
		let (payment, coin) = self.paid(hash).await?;
		let nodes: Vec<[u8; 32]> = coin.release_nodes().into_iter().map(|(_, h)| h).collect();
		let round = match self.store.latest_final_round().await? {
			Some(id) => self.store.round(id).await?,
			None => None,
		};
		let mut released = vec![];
		for n in &nodes {
			if !self.store.paid_send_releases(&payment.htlc_leaf_id, n).await?.is_empty() {
				released.push(*n);
			}
		}
		Ok(ReleaseTerms { payment, nodes, round, released })
	}

	/// Takes the sender's releases of the lowest nodes its paid payment
	/// `hash`'s `htlc-1` coin rests on, each naming the connector asset of
	/// round `round_txid`, which must be final. Returns the nodes whose
	/// release is recorded.
	pub async fn take_releases(&self, hash: &[u8; 32], round_txid: &[u8; 32], releases: &[([u8; 32], elements::secp256k1_zkp::schnorr::Signature)])
		-> Result<Vec<[u8; 32]>, SendError>
	{
		let (payment, coin) = self.paid(hash).await?;
		let round = self.store.round_by_txid(round_txid).await?
			.filter(|r| r.state == crate::store::RoundState::Final)
			.ok_or_else(|| SendError::RoundNotFinal(crate::signer::hex(round_txid)))?;
		let m = crate::watcher::round_connector(&round);
		let nodes = coin.release_nodes();
		let mut done = vec![];
		for (node, sig) in releases {
			let Some((chain, _)) = nodes.iter().find(|(_, h)| h == node) else {
				return Err(SendError::NotOnNode(crate::signer::hex(node)));
			};
			let release = arca_covenant::Release { chain: *chain, node_hash: *node, owner: coin.leaf.owner, connector: m };
			if release.verify(sig).is_err() {
				return Err(SendError::BadRelease(crate::signer::hex(node)));
			}
			self.store.insert_paid_send_release(&payment.htlc_leaf_id, round.round_id, node, &m.into_inner().to_byte_array(),
				&<[u8; 64]>::try_from(sig.as_ref().as_slice()).expect("64 bytes")).await?;
			done.push(*node);
		}
		if !done.is_empty() {
			log::info!("lightning: the sender of paid payment {} released {} node(s), naming round {}", crate::signer::hex(hash),
				done.len(), round.round_id);
		}
		Ok(done)
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeView {
	Complete([u8; 32]),
	Pending,
	Failed(Option<u64>),
	Never,
}

/// What [`Sends::pay`] does with what the node holds of a payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
	/// Paid, with the preimage.
	Paid([u8; 32]),
	/// Nothing yet: the payment is asked about again.
	Wait,
	/// Failed, and why: the leaf goes back to its owner.
	Failed(&'static str),
	/// Never started: paid now.
	Pay,
}

/// How long after its first part started a `pay` of `retry` seconds can
/// still try another route, in seconds: its time to retry and two minutes
/// for the node to give up the last part.
fn retry_window(retry: u32) -> u64 {
	retry as u64 + 120
}

/// What to do with `view`, what the node holds of a payment, at `unix`
/// (seconds), `near` saying the leaf's timeout is within the stall margin.
/// A payment whose every part failed is failed only once the `pay` that
/// started it can no longer try another route ([`retry_window`]), near the
/// timeout as much as far from it: an earlier run's `pay` that succeeded
/// after the payment was called failed would pay the invoice from the
/// operator's own funds, the leaf co-signed back to its owner. Only a
/// payment the node never started is failed for being near.
fn next_step(view: NodeView, near: bool, unix: u64, retry: u32) -> Step {
	match view {
		NodeView::Complete(pre) => Step::Paid(pre),
		NodeView::Pending => Step::Wait,
		NodeView::Failed(None) => Step::Wait,
		NodeView::Failed(Some(started)) if unix < started.saturating_add(retry_window(retry)) => Step::Wait,
		NodeView::Failed(Some(_)) => Step::Failed("the node failed every part of the payment"),
		NodeView::Never if near => Step::Failed("the leaf's timeout is within the operator's stall margin: the payment is not started"),
		NodeView::Never => Step::Pay,
	}
}

/// How a request stands to what the operator holds for its payment hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
	/// Nothing co-signed, nothing recorded: a new payment, taken only on the
	/// operator's terms as they stand now.
	New,
	/// Its transfer is co-signed and its payment not recorded: the server
	/// stopped between the two. The payment is recorded now, on the terms
	/// the transfer was co-signed on.
	Cosigned,
	/// Recorded, for this transfer.
	Recorded,
}

/// How the request whose transfer is `transfer_id`, co-signed or not
/// (`cosigned`), stands to `recorded`, the payment recorded for its hash:
/// refused when that payment is another transfer's.
fn standing(recorded: Option<&SendRow>, cosigned: bool, transfer_id: &[u8; 32]) -> Result<Standing, SendError> {
	match recorded {
		Some(r) if r.transfer_id != *transfer_id => Err(SendError::InUse(format!("a payment for hash {} is {} already, by another \
			transfer: an invoice is paid once", crate::signer::hex(&r.payment_hash), r.state.name()))),
		Some(_) => Ok(Standing::Recorded),
		None if cosigned => Ok(Standing::Cosigned),
		None => Ok(Standing::New),
	}
}

/// The timeout `t` a new payment's leaf takes at the median time `now`:
/// between `timeout_seconds` and twice that past it.
fn check_timeout(config: &SendConfig, t: u32, now: u32) -> Result<(), SendError> {
	let (lo, hi) = (now.saturating_add(config.timeout_seconds), now.saturating_add(config.timeout_seconds.saturating_mul(2)));
	if t < lo || t > hi {
		return Err(SendError::Htlc(format!("the htlc-1 leaf's timeout {} is not between {} and {} (median times)", t, lo, hi)));
	}
	Ok(())
}

/// The JSON of a payment, as `lightning_send` and `lightning_send_status`
/// answer it.
pub fn payment_json(r: &SendRow) -> Value {
	let mut v = json!({
		"payment_hash": crate::signer::hex(&r.payment_hash),
		"asset": AssetId::from_byte_array(r.asset).to_string(),
		"amount": r.amount.to_string(),
		"fee": r.fee.to_string(),
		"htlc_leaf_id": crate::signer::hex(&r.htlc_leaf_id),
		"state": r.state.name(),
	});
	if let Some(p) = &r.preimage {
		v["preimage"] = json!(crate::signer::hex(p));
	}
	if let Some(why) = &r.reason {
		v["reason"] = json!(why);
	}
	v
}

#[cfg(test)]
mod test {
	use super::*;

	/// R7j F7, read from the bound alone: a payment whose lock times add up
	/// to the bound resolves before its leaf's timeout through a stall of up
	/// to the margin, the chain at half its pace besides; without the
	/// margin, the same stall takes it past the timeout.
	#[test]
	fn a_payments_lock_bound_keeps_a_margin_for_a_stall() {
		let (block, margin) = (60u32, 6 * 3600u32);
		let now = 1_800_000_000u32;
		for timeout in [86_400 + 600, 2 * 86_400, 8 * 3600 + 600] {
			let t = now + timeout;
			let blocks = lock_bound(t, now, block, margin) as u64;
			// The last block of the lock comes after a stall of `margin` and
			// every block at twice the published interval.
			let resolved = now as u64 + margin as u64 + blocks * 2 * block as u64;
			println!("timeout {} s: {} blocks; resolved by {} at the latest, the leaf times out at {}", timeout, blocks, resolved, t);
			assert!(resolved <= t as u64, "a stall of {} s takes a payment of {} blocks past the timeout", margin, blocks);
			let unguarded = lock_bound(t, now, block, 0) as u64;
			assert!(now as u64 + margin as u64 + unguarded * 2 * block as u64 > t as u64, "without the margin the stall breaks it");
		}
		assert_eq!(lock_bound(now + 100, now, block, margin), 0, "no room left: no lock time");
	}

	/// A server that starts again near a leaf's timeout finds every part of
	/// its payment failed on the node, while the `pay` its earlier run
	/// started may still try another route: the payment waits until that
	/// `pay` has run out, within the stall margin as outside it, and is
	/// failed only then.
	#[test]
	fn a_payment_whose_parts_failed_waits_out_the_earlier_pay_however_near_the_timeout() {
		let retry = 60u32;
		let started = 1_800_000_000u64;
		let over = started + retry as u64 + 120;
		for near in [true, false] {
			for unix in [started, started + 1, started + retry as u64, over - 1] {
				assert_eq!(next_step(NodeView::Failed(Some(started)), near, unix, retry), Step::Wait,
					"{} s after its first part, near the timeout: {}", unix - started, near);
			}
			for unix in [over, over + 1, over + 86_400] {
				assert_eq!(next_step(NodeView::Failed(Some(started)), near, unix, retry), Step::Failed("the node failed every part of the payment"),
					"{} s after its first part, near the timeout: {}", unix - started, near);
			}
			// A failed node reply without a usable `created_at` never decides failed.
			assert_eq!(next_step(NodeView::Failed(None), near, over + 86_400, retry), Step::Wait);
			// A restart with a shorter config still honours the original persisted retry window.
			assert_eq!(next_step(NodeView::Failed(Some(started)), near, started + 200, 600), Step::Wait);
			// What the node says for good is taken at once, either way.
			assert_eq!(next_step(NodeView::Complete([7; 32]), near, started, retry), Step::Paid([7; 32]));
			assert_eq!(next_step(NodeView::Pending, near, over + 86_400, retry), Step::Wait);
		}
		// Only a payment never started is failed for being near, and paid
		// otherwise.
		assert!(matches!(next_step(NodeView::Never, true, started, retry), Step::Failed(why) if why.contains("stall margin")));
		assert_eq!(next_step(NodeView::Never, false, started, retry), Step::Pay);
	}

	fn config() -> SendConfig {
		SendConfig {
			operator_delay: RelativeTime::from_units(1).unwrap(), owner_delay: RelativeTime::from_units(3).unwrap(),
			timeout_seconds: 86_400, block_seconds: 60, retry_seconds: 60, stall_margin_seconds: 6 * 3600,
		}
	}

	fn row(transfer_id: [u8; 32]) -> SendRow {
		SendRow {
			payment_hash: [1; 32], asset: [2; 32], invoice: "an invoice".into(), amount: 30_000, fee: 40, transfer_id, htlc_leaf_id: [3; 32],
			state: SendState::Paying, preimage: None, reason: None, retry_seconds: Some(60),
		}
	}

	/// The server stops after it co-signed a payment's transfer and before
	/// it recorded the payment. The wallet asks again past the slack its
	/// leaf's timeout had: a new payment with that timeout is refused, and
	/// this one, whose transfer is co-signed, is no new payment, so its
	/// timeout is not judged again and it is recorded.
	#[test]
	fn a_transfer_co_signed_before_a_stop_is_no_new_payment_past_its_timeouts_window() {
		let c = config();
		let now = 1_800_000_000u32;
		let (transfer, other) = ([9u8; 32], [8u8; 32]);
		// As a wallet builds it: 600 s over the least timeout.
		let t = now + c.timeout_seconds + 600;
		assert_eq!(standing(None, false, &transfer).unwrap(), Standing::New);
		check_timeout(&c, t, now).unwrap();
		// Co-signed, not recorded; asked again as the chain moves on.
		for later in [now, now + 600, now + 601, now + 3_600, t, t + 86_400] {
			assert_eq!(standing(None, true, &transfer).unwrap(), Standing::Cosigned, "{} s on", later - now);
		}
		// The window is a new payment's alone: 601 s on, this timeout is
		// refused to one.
		check_timeout(&c, t, now + 600).unwrap();
		let e = check_timeout(&c, t, now + 601).unwrap_err();
		assert!(matches!(&e, SendError::Htlc(m) if m.contains("is not between")), "{}", e);
		assert!(matches!(check_timeout(&c, now + 2 * c.timeout_seconds + 1, now), Err(SendError::Htlc(_))), "past twice the least");
		// Recorded then, the same request is answered from the record, and
		// another transfer for the hash refused, co-signed or not.
		assert_eq!(standing(Some(&row(transfer)), true, &transfer).unwrap(), Standing::Recorded);
		for cosigned in [true, false] {
			let e = standing(Some(&row(other)), cosigned, &transfer).unwrap_err();
			assert_eq!(e.code(), "in_use", "{}", e);
		}
		// Large timeout_seconds does not overflow in check_timeout.
		let huge = SendConfig { timeout_seconds: u32::MAX / 2 + 10, ..config() };
		assert!(check_timeout(&huge, u32::MAX, now).is_ok());
	}
}
