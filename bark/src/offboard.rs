
use anyhow::Context;
use bitcoin::{Amount, Txid};
use log::{info, warn};

use ark::VtxoId;
use ark::vtxo::VtxoRef;

use crate::Wallet;
use crate::actions::{CancelOutcome, DriveMode, WalletActionId};
use crate::actions::offboard::{
	Offboard, Progress, StartOffboardSpec, cancel_offboard, price_whole_offboard, start_offboard,
};

/// What the server takes to offboard coins whole, as the wallet prices it before it
/// commits to anything ([Wallet::price_offboard_vtxos]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffboardCost {
	/// The coins the offboard takes
	pub vtxos: Vec<VtxoId>,
	/// Their total amount, before the offboard fee
	pub amount: Amount,
	/// The server's fee, at the fee rate it quoted for this offboard: what the offboard
	/// pays, or `None` when the server's schedule overflows. The destination gets the
	/// amount less this.
	pub fee: Option<Amount>,
}

/// An offboard of whole coins the wallet has priced and not committed to. Pricing locks
/// no coin, signs nothing and sends the server nothing but the question of its fee rate.
/// [Wallet::offboard_priced] then makes the offboard for exactly the fee in
/// [PricedOffboard::cost]: it does not ask for the rate again.
///
/// A caller that puts a condition on what an offboard costs reads the cost here and
/// hands back only the offboard it will pay for.
#[derive(Debug, Clone)]
pub struct PricedOffboard {
	action: Result<Offboard, String>,
	cost: OffboardCost,
}

impl PricedOffboard {
	/// The coins, their amount and the fee the offboard pays
	pub fn cost(&self) -> &OffboardCost {
		&self.cost
	}
}

impl Wallet {
	/// Returns every in-progress offboard checkpoint.
	pub async fn pending_offboards(&self) -> anyhow::Result<Vec<Offboard>> {
		let mut result = Vec::new();
		for cp in self.inner.db.get_all_wallet_action_checkpoints().await? {
			if let Some(o) = cp.into_offboard() {
				result.push(o);
			}
		}
		Ok(result)
	}

	/// Drives every pending offboard forward by one step (or to completion
	/// if it's ready). Each action runs to its next park independently;
	/// errors on one don't stop the others.
	///
	/// Each offboard is driven from its checkpoint as it stands once its lock
	/// is held, not from the list read here: by then another drive may have
	/// moved it on, or a cancel ended it ([Wallet::drive_action]).
	pub async fn sync_pending_offboards(&self) -> anyhow::Result<()> {
		let pending = self.pending_offboards().await?;
		if pending.is_empty() {
			return Ok(());
		}
		info!("Syncing {} pending offboard(s)", pending.len());
		for action in pending {
			let id = action.id();
			if let Err(e) = self.drive_action(action, DriveMode::UntilParkOrDone).await {
				warn!("Failed to sync offboard {}: {:#}", id, e);
			}
		}
		Ok(())
	}

	/// Cancel a pending offboard that will not complete, by its action id.
	///
	/// Every vtxo the offboard holds becomes spendable again, its movement is
	/// recorded as canceled, and it is removed so that no sync retries it. If
	/// that is cut short, the offboard stays canceled and the next sync, or
	/// cancel, completes it.
	///
	/// An offboard that had already ended, failed or canceled, and whose
	/// cleanup was cut short, is not canceled again: its cleanup is completed,
	/// and [CancelOutcome::CleanupCompleted] says how it had ended.
	///
	/// Refused, changing nothing, while its split may be with the server, or
	/// when the offboard may already have handed its forfeit signatures to the
	/// server, or its tx was signed or broadcast: its vtxos may belong to the
	/// server by then (see [Progress::cancel_refusal]). Also refused while the
	/// offboard is being driven, e.g. by a sync running alongside.
	pub async fn cancel_offboard(&self, id: &WalletActionId) -> anyhow::Result<CancelOutcome> {
		let guard = self.try_lock_action(id).await
			.with_context(|| format!("offboard {} is being worked on right now; try again", id))?;
		let action = self.offboard_checkpoint(id).await?
			.with_context(|| format!("no pending offboard with id {}", id))?;
		cancel_offboard(self, &action, &guard).await
	}

	/// Fetches the current checkpoint for the given action id, if any.
	pub async fn offboard_checkpoint(&self, id: &WalletActionId)
		-> anyhow::Result<Option<Offboard>>
	{
		Ok(self.inner.db.get_wallet_action_checkpoint(id).await?
			.and_then(|cp| cp.into_offboard()))
	}

	/// Send to an onchain address using your offchain balance.
	///
	/// We can only offboard whole VTXOs, so this kicks off an arkoor
	/// split first to produce an exact-sized vtxo plus change, then
	/// offboards the new vtxo.
	pub async fn send_onchain(
		&self,
		destination: bitcoin::Address,
		amount: Amount,
	) -> anyhow::Result<Txid> {
		let action = start_offboard(
			self, destination, StartOffboardSpec::SendOnchain { amount },
		).await?;
		self.run_offboard(action).await
	}

	/// Offboard all VTXOs to a given [bitcoin::Address].
	pub async fn offboard_all(&self, address: bitcoin::Address) -> anyhow::Result<Txid> {
		let input_vtxos = self.spendable_vtxos().await?;
		let action = start_offboard(
			self, address, StartOffboardSpec::OffboardWhole { vtxos: input_vtxos },
		).await?;
		self.run_offboard(action).await
	}

	/// Offboard the given VTXOs to a given [bitcoin::Address].
	pub async fn offboard_vtxos<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
		address: bitcoin::Address,
	) -> anyhow::Result<Txid> {
		let priced = self.price_offboard_vtxos(vtxos, address).await?;
		self.offboard_priced(priced).await
	}

	/// Prices the offboard [Wallet::offboard_vtxos] would make of `vtxos` to `address`,
	/// without committing to it: no coin is locked and nothing is signed.
	/// [Wallet::offboard_priced] then makes it for exactly that fee.
	pub async fn price_offboard_vtxos<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
		address: bitcoin::Address,
	) -> anyhow::Result<PricedOffboard> {
		let mut input_vtxos = vec![];
		for v in vtxos {
			let id = v.vtxo_id();
			let vtxo = match self.inner.db.get_wallet_vtxo(id).await? {
				Some(vtxo) => vtxo,
				_ => bail!("cannot find requested vtxo: {}", id),
			};
			input_vtxos.push(vtxo);
		}
		let ids = input_vtxos.iter().map(|v| v.id()).collect();
		let amount = input_vtxos.iter().map(|v| v.amount()).sum();
		let (fee, action) = price_whole_offboard(self, address, input_vtxos).await?;
		let cost = OffboardCost { vtxos: ids, amount, fee };
		Ok(PricedOffboard { action, cost })
	}

	/// Makes an offboard [Wallet::price_offboard_vtxos] priced, as [Wallet::offboard_vtxos]
	/// does. It pays the fee that was priced.
	pub async fn offboard_priced(&self, priced: PricedOffboard) -> anyhow::Result<Txid> {
		let action = priced.action.map_err(|e| anyhow::anyhow!(e))?;
		self.run_offboard(action).await
	}

	async fn run_offboard(&self, action: Offboard) -> anyhow::Result<Txid> {
		let offboard_id = action.id();
		let guard = self.try_lock_action(&offboard_id).await
			.context("offboard action already in progress")?;

		self.inner.db.upsert_wallet_action_checkpoint(&offboard_id, &action.clone().into()).await
			.context("failed to persist initial offboard checkpoint")?;

		// Drive once synchronously to get past the server interaction; the
		// rest (confirmation polling) is left to sync_pending_offboards.
		self.drive_action_with_guard(action, DriveMode::UntilParkOrDone, guard).await?;

		match self.offboard_checkpoint(&offboard_id).await? {
			Some(o) => match o.progress {
				Progress::AwaitingConfirmations { offboard_txid, .. } => Ok(offboard_txid),
				// A transient error parked the action before broadcast (the
				// executor logged the error itself). The checkpoint
				// survives, so the next wallet sync re-drives it.
				other => bail!(
					"offboard {} could not complete yet (parked in {:?}); \
					it remains pending and will be retried on wallet sync",
					offboard_id, other,
				),
			},
			None => bail!("offboard {} finished without producing a txid", offboard_id),
		}
	}
}
