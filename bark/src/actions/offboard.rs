//! State machine for outgoing offboards (offboard whole vtxos *and*
//! arkoor-prep-then-offboard for [`Wallet::send_onchain`]).
//!
//! Identity (`id`, `destination`, `fee_rate`, `kind`) and the parameters
//! fixed at the start (inputs, amounts) live on the action as top-level
//! fields; the mutable bit is [`Progress`], a small enum that names the
//! phases of the state machine and only carries the fields the phase
//! actually has.
//!
//! Both entry points share the same skeleton:
//! - [`start_offboard`] selects inputs and derives the offboard key (both
//!   for `SendOnchain` only), validates fee and dust constraints, and
//!   returns the action in [`Progress::Start`]; [`lock_vtxos`] then locks
//!   the inputs under the action id.
//! - For `SendOnchain` only, the inputs are split by an arkoor into an
//!   exact-sized offboard vtxo plus change: [`Progress::PrepareSplit`] checks
//!   the locked inputs can still be split, [`Progress::SplitRequested`] is
//!   written before the request goes to the server, [`arkoor_split_offboard`]
//!   has the server cosign it and keeps the signed vtxos in
//!   [`Progress::SplitCosigned`], [`record_arkoor_split`] stores them in the
//!   wallet, and [`register_arkoor_split`] registers them with the server.
//! - Both kinds converge in [`prepare_offboard`], which has the server
//!   build the offboard tx and validates it
//!   ([`Progress::OffboardTxPrepared`]), and [`finish_offboard`], which
//!   signs our forfeits and trades them for the signed offboard tx
//!   ([`Progress::ReadyForBroadcast`]).
//! - [`broadcast_offboard`] publishes the signed tx
//!   ([`Progress::AwaitingConfirmations`]).
//! - [`settle_offboard`] marks the vtxos spent and finalises the movement
//!   once the tx has enough confirmations.
//!
//! Until the finish step no forfeit signature has left the wallet, so an
//! offboard can still be abandoned and everything it holds given back
//! ([`Progress::cancel_refusal`]), except while its split may be with the
//! server. In that stretch an offboard whose step needs a vtxo that has
//! expired ends by itself (`Offboard::fail_if_expired`), and its owner can
//! cancel it ([`Wallet::cancel_offboard`]). A split that may be with the
//! server ends only once the server has refused it and one of its inputs has
//! expired. Either way it first enters [`Progress::Abandoned`], from which
//! nothing leads but its cleanup, so a cleanup cut short is completed later
//! and the offboard never resumes.

use std::collections::HashSet;
use std::iter;
use std::time::Duration;

use anyhow::Context;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, FeeRate, SignedAmount, Transaction, Txid};
use bitcoin::hashes::Hash;
use log::{debug, error, info, trace, warn};

use ark::{musig, ProtocolEncoding, Vtxo, VtxoPolicy, VtxoId, fees};
use ark::arkoor::ArkoorDestination;
use ark::attestations::OffboardRequestAttestation;
use ark::fees::VtxoFeeInfo;
use ark::offboard::{OffboardForfeitContext, OffboardForfeitError, OffboardRequest};
use ark::vtxo::{Full, VtxoRef};
use bitcoin_ext::{BlockHeight, TxStatus};
use server_rpc::{protos, TryFromBytes};

use crate::{Wallet, WalletVtxo};
use crate::actions::{
	ActionLockGuard, Advance, AdvanceError, CancelOutcome, WalletAction, WalletActionId,
	BASE_RETRY_BACKOFF,
};
use crate::arkoor::{split_change_amount, ArkoorCreateError};
use crate::movement::update::MovementUpdate;
use crate::movement::{MovementDestination, MovementId, MovementStatus};
use crate::subsystem::{OffboardMovement, Subsystem};
use crate::vtxo::{VtxoLockHolder, VtxoState, VtxoStateKind};

/// How long to sleep between confirmation polls while a tx is in
/// mempool or has too few confirmations.
pub(crate) const CONFIRMATION_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// An outgoing offboard, persisted as a single checkpoint row and
/// driven across crashes by the executor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offboard {
	// Set at start, immutable thereafter:
	pub id: WalletActionId,
	pub destination: bitcoin::Address<bitcoin::address::NetworkUnchecked>,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub onchain_output_amount: Amount,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub committed_fee: Amount,
	pub committed_fee_rate: FeeRate,
	pub kind: OffboardKind,

	// Mutable state:
	pub progress: Progress,
}

impl Offboard {
	pub fn id(&self) -> WalletActionId {
		self.id.clone()
	}

	pub fn check_destination(&self, network: bitcoin::Network) -> anyhow::Result<bitcoin::Address> {
		Ok(self.destination.clone().require_network(network)?)
	}

	/// The vtxos the current step spends, registers or forfeits: whether
	/// they have expired decides whether the step can still succeed.
	///
	/// Empty once the offboard is [Progress::Abandoned]: it has no step left,
	/// only the cleanup that releases what it still holds
	/// ([Wallet::wallet_action_vtxo_ids] lists those).
	pub fn step_vtxo_ids(&self) -> Vec<VtxoId> {
		match &self.progress {
			Progress::Start |
			Progress::PrepareSplit |
			Progress::SplitWithArkoor |
			Progress::SplitRequested => self.kind.vtxo_ids().clone(),
			Progress::SplitCosigned { offboard_vtxos, change_vtxos } => {
				offboard_vtxos.iter().chain(change_vtxos).map(|v| v.id()).collect()
			},
			Progress::ArkoorRegistrationRequired { offboard_vtxo_ids, change_vtxo_ids } => {
				offboard_vtxo_ids.iter().chain(change_vtxo_ids).copied().collect()
			},
			Progress::ReadyForOffboard { offboard_vtxo_ids, .. } |
			Progress::OffboardTxPrepared { offboard_vtxo_ids, .. } |
			Progress::ReadyForBroadcast { offboard_vtxo_ids, .. } |
			Progress::AwaitingConfirmations { offboard_vtxo_ids, .. } => offboard_vtxo_ids.clone(),
			Progress::Abandoned { .. } => Vec::new(),
		}
	}

	/// The vtxos a `SendOnchain` split made to be offboarded, once the split
	/// has run. They are the wallet's own until forfeited, so an offboard
	/// that ends before that gives them back along with its change.
	fn split_offboard_vtxo_ids(&self) -> Vec<VtxoId> {
		if !matches!(self.kind, OffboardKind::SendOnchain { .. }) {
			return Vec::new();
		}
		match &self.progress {
			Progress::Start |
			Progress::PrepareSplit |
			Progress::SplitWithArkoor |
			Progress::SplitRequested => Vec::new(),
			Progress::SplitCosigned { offboard_vtxos, .. } => {
				offboard_vtxos.iter().map(|v| v.id()).collect()
			},
			Progress::ArkoorRegistrationRequired { offboard_vtxo_ids, .. } |
			Progress::ReadyForOffboard { offboard_vtxo_ids, .. } |
			Progress::OffboardTxPrepared { offboard_vtxo_ids, .. } |
			Progress::ReadyForBroadcast { offboard_vtxo_ids, .. } |
			Progress::AwaitingConfirmations { offboard_vtxo_ids, .. } => offboard_vtxo_ids.clone(),
			Progress::Abandoned { split_offboard_vtxo_ids, .. } => split_offboard_vtxo_ids.clone(),
		}
	}

	/// This offboard abandoned, for `ending` and `reason`: see
	/// [Progress::Abandoned].
	///
	/// The caller must have made sure that everything the offboard holds is
	/// still the wallet's own, as [Progress::cancel_refusal] tells in general.
	fn abandon(&self, ending: Ending, reason: String) -> Offboard {
		Offboard {
			progress: Progress::Abandoned {
				ending,
				reason,
				split_offboard_vtxo_ids: self.split_offboard_vtxo_ids(),
			},
			..self.clone()
		}
	}

	/// End this offboard if a vtxo its current step needs has expired, as
	/// long as abandoning it is still safe ([Progress::cancel_refusal]).
	///
	/// Such an offboard can never complete: the server refuses expired vtxos
	/// as arkoor inputs, so a `SendOnchain` split of one is refused for good,
	/// and while the action holds the vtxo locked the maintenance refresh,
	/// which does take expired vtxos, can't reach it either. Retrying would
	/// go on for ever. So it moves on to [Progress::Abandoned], whose cleanup
	/// records its movement as failed, releases every vtxo the action holds,
	/// expired or not, and removes the checkpoint, so the action never runs
	/// again.
	///
	/// Returns `None`, to carry on as before, when nothing the step needs has
	/// expired, the tip can't be read, the action is already abandoned, or it
	/// is where its vtxos may be the server's: once its split may have reached
	/// the server, or its forfeits. Those stay locked whatever their expiry.
	///
	/// One exception: a [Progress::SplitWithArkoor] written by an older bark,
	/// whose inputs are all still locked by it and untouched, with nothing a
	/// split makes in the wallet (`Offboard::split_left_no_trace`). The testnet
	/// faucet's offboard that retried for ever is one: it picked an input that
	/// had already expired, which the server refuses to split.
	pub(crate) async fn fail_if_expired(
		&self,
		wallet: &Wallet,
	) -> anyhow::Result<Option<Advance<Self>>> {
		match &self.progress {
			Progress::Abandoned { .. } => return Ok(None),
			// Whether its split may be with the server is for the wallet to tell.
			Progress::SplitWithArkoor => {},
			progress if progress.cancel_refusal().is_some() => return Ok(None),
			_ => {},
		}
		self.abandon_for_expiry(wallet, None).await
	}

	/// This offboard abandoned, as failed, if a vtxo its current step needs has
	/// expired; `None` when none has, or the tip can't be read.
	///
	/// The caller decides whether the phase lets it go. A split that may have
	/// reached the server is kept, whatever has expired, while the wallet shows
	/// a trace of it (`Offboard::split_left_no_trace`). `refusal` is the
	/// server's answer to the step, if it gave one, for the reason recorded.
	async fn abandon_for_expiry(
		&self,
		wallet: &Wallet,
		refusal: Option<&AdvanceError>,
	) -> anyhow::Result<Option<Advance<Self>>> {
		let tip = match wallet.inner.chain.tip().await {
			Ok(tip) => tip,
			Err(e) => {
				debug!("offboard {}: no chain tip to check its vtxos' expiry against: {:#}",
					self.id, e,
				);
				return Ok(None);
			},
		};
		let mut vtxos = Vec::new();
		for id in self.step_vtxo_ids() {
			if let Some(vtxo) = wallet.inner.db.get_wallet_vtxo(id).await? {
				vtxos.push(vtxo);
			}
		}
		let expired = expired_vtxo_ids(&vtxos, tip);
		if expired.is_empty() {
			return Ok(None);
		}

		if self.progress.split_may_be_with_server() && !self.split_left_no_trace(wallet).await? {
			warn!("offboard {} in phase {} has expired input(s) {}, but the wallet shows its \
				split may have run (an input it no longer holds, or a vtxo it holds that is \
				no input); its vtxos stay locked",
				self.id, self.progress.name(), list_vtxo_ids(&expired),
			);
			return Ok(None);
		}

		let mut reason = format!(
			"offboard {} can never complete in phase {}: its vtxo(s) {} had expired by \
			block {}; it has ended and what it held is spendable again, for a refresh",
			self.id, self.progress.name(), list_vtxo_ids(&expired), tip,
		);
		if let Some(refusal) = refusal {
			reason = format!("{}; the server refused its split: {}", reason, refusal);
		}
		Ok(Some(Advance::Next(self.abandon(Ending::Failed, reason))))
	}

	/// Whether the wallet shows nothing of this offboard's `SendOnchain` split
	/// having run: every input is still locked by the offboard, and it holds
	/// no other vtxo.
	///
	/// A split is only known to the wallet once the server's answer is in: the
	/// step that gets it stores the vtxos the split made, locked by the
	/// offboard, and marks the inputs spent. A bark that wrote
	/// [Progress::SplitWithArkoor] did all of that in the step that sent the
	/// request, so any of it left behind means the server cosigned the split
	/// and its inputs are no longer ours to give back.
	async fn split_left_no_trace(&self, wallet: &Wallet) -> anyhow::Result<bool> {
		let inputs = self.kind.vtxo_ids();
		let ours = VtxoState::Locked { holder: Some(VtxoLockHolder::Action { id: self.id.clone() }) };
		for id in inputs {
			match wallet.inner.db.get_wallet_vtxo(*id).await? {
				Some(vtxo) if vtxo.state == ours => {},
				_ => return Ok(false),
			}
		}
		let held = wallet.get_vtxos_locked_by_action(&self.id).await?;
		Ok(held.iter().all(|v| inputs.contains(&v.id())))
	}
}

/// The ids of the vtxos among `vtxos` that have expired at `tip`.
///
/// A vtxo expiring at the tip itself counts as expired, as in
/// [InputSelection::expires_after](crate::vtxo::selection::InputSelection::expires_after).
pub(crate) fn expired_vtxo_ids(vtxos: &[WalletVtxo], tip: BlockHeight) -> Vec<VtxoId> {
	vtxos.iter().filter(|v| v.expiry_height() <= tip).map(|v| v.id()).collect()
}

fn list_vtxo_ids(ids: &[VtxoId]) -> String {
	ids.iter().map(|id| id.to_string()).collect::<Vec<_>>().join(", ")
}

/// Which flavour of offboard this action drives.
///
/// `OffboardWhole` is reached from [`Wallet::offboard`] / [`Wallet::offboard_all`]
/// / [`Wallet::offboard_vtxos`]: the inputs are forfeited directly to
/// the offboard tx, fees come out of the gross amount.
///
/// `SendOnchain` is reached from [`Wallet::send_onchain`]: the user gives an
/// amount and the wallet must first arkoor-split its vtxos into an
/// exact-sized output (held by `offboard_pubkey`) plus change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OffboardKind {
	/// Forfeit the listed vtxos as-is to the offboard tx.
	OffboardWhole {
		input_vtxo_ids: Vec<VtxoId>,
	},
	/// Run an arkoor first; offboard the resulting exact-sized vtxo.
	SendOnchain {
		input_vtxo_ids: Vec<VtxoId>,
		/// Holds the arkoor-output (offboard input) vtxo.
		arkoor_key_index: u32,
		/// Holds the arkoor change. Must differ from `arkoor_key_index`: the
		/// arkoor builder refuses a change output paying the destination.
		change_key_index: u32,
		/// Change piece amounts fixed at start. `None` when persisted by a
		/// pre-split bark, meaning one whole change output.
		#[serde(default, with = "crate::utils::serde::opt_amount_vec_sat")]
		change_pieces: Option<Vec<Amount>>,
	},
}

impl OffboardKind {
	fn deduct_fees_from_gross_amount(&self) -> bool {
		match self {
			OffboardKind::OffboardWhole { .. } => true,
			OffboardKind::SendOnchain { .. } => false,
		}
	}

	fn vtxo_ids(&self) -> &Vec<VtxoId> {
		match self {
			OffboardKind::OffboardWhole { input_vtxo_ids } => input_vtxo_ids,
			OffboardKind::SendOnchain { input_vtxo_ids, .. } => input_vtxo_ids,
		}
	}
}

/// How an abandoned offboard ends ([Progress::Abandoned]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ending {
	/// It could not lock its inputs, so it never started: it records no
	/// movement.
	NotStarted,
	/// It failed: its movement ends as failed.
	Failed,
	/// Its owner canceled it: its movement ends as canceled.
	Canceled,
}

impl Ending {
	/// The status its movement ends with, if it records one.
	fn movement_status(self) -> Option<MovementStatus> {
		match self {
			Ending::NotStarted => None,
			Ending::Failed => Some(MovementStatus::Failed),
			Ending::Canceled => Some(MovementStatus::Canceled),
		}
	}
}

/// The phases of offboarding.
///
/// `PrepareSplit`, `SplitRequested`, `SplitCosigned` and
/// `ArkoorRegistrationRequired` are only reached from the `SendOnchain` kind,
/// in that order; the `OffboardWhole` kind transitions directly from `Start`
/// to `ReadyForOffboard`. `SplitWithArkoor` is only ever read from a
/// checkpoint an older bark wrote. Any phase that [Progress::cancel_refusal]
/// lets go can end in `Abandoned`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Progress {
	/// Inputs need locking, but we have selected VTXOs to offboard.
	Start,
	/// `SendOnchain` intermediate: the inputs are locked, and need an arkoor
	/// split so we can offboard the exact amount requested. Nothing has been
	/// sent to the server yet, so the offboard can still be cancelled, and ends
	/// by itself if an input has expired, which the server would refuse to
	/// split.
	PrepareSplit,
	/// `SendOnchain` intermediate, as an older bark wrote it: its split step
	/// sent the cosign request to the server and stored what came back all
	/// from this phase, so a checkpoint here may be one that step left
	/// partway, with the server holding the inputs spent. This bark never
	/// writes it.
	///
	/// So it can't be cancelled. Driven, it moves on to
	/// [Progress::SplitRequested], which asks the server again. It ends by
	/// itself only where an input has expired and the wallet shows nothing of
	/// a split (`Offboard::split_left_no_trace`).
	SplitWithArkoor,
	/// `SendOnchain` intermediate: the split's cosign request may have reached
	/// the server, which holds the inputs spent once it cosigns. Written before
	/// the request is sent, so that from here on nothing gives the inputs back
	/// before the server's answer is known.
	///
	/// A transient error or a crash sends the request again: the server
	/// cosigns again a split it has already cosigned (as driving every step
	/// twice, under `BARK_DOUBLE_DRIVE_ACTIONS`, has it do), so the outcome is
	/// recovered. A refusal doesn't prove that the server holds no split: the
	/// request refused may repeat one whose answer was lost. So the offboard
	/// waits here, its inputs locked, and ends only once the server has
	/// refused it and an input has expired: the server never splits an
	/// expired vtxo, so it never cosigns this split again.
	SplitRequested,
	/// `SendOnchain` intermediate: the server cosigned the split, so the inputs
	/// are spent and the vtxos it made are ours. They are kept here, written in
	/// one go once the server's answer is in, so that storing them in the
	/// wallet, marking the inputs spent and recording the movement needs
	/// nothing more from the server.
	SplitCosigned {
		#[serde(with = "ark::encode::serde::vec")]
		offboard_vtxos: Vec<Vtxo<Full>>,
		#[serde(with = "ark::encode::serde::vec")]
		change_vtxos: Vec<Vtxo<Full>>,
	},
	/// `SendOnchain` intermediate: arkoor done, yet to be registered with the server.
	/// Both the offboard vtxos and the change are held locked until registration
	/// succeeds; only then is the change released as spendable.
	ArkoorRegistrationRequired {
		offboard_vtxo_ids: Vec<VtxoId>,
		change_vtxo_ids: Vec<VtxoId>,
	},
	/// VTXOs are locked, (potential) split is done, now we can start the actual offboard.
	ReadyForOffboard {
		/// In the case of `SendOnchain` this is the arkoor VTXOs we just created, in the case
		/// of `OffboardWhole` this is the VTXOs we selected to offboard.
		offboard_vtxo_ids: Vec<VtxoId>,
		/// Set when we fell back here from [Progress::OffboardTxPrepared]
		/// because the server's session disappeared before we could finish
		/// it, and its tx wasn't visible on chain. If the fresh prepare then
		/// gets rejected because the inputs are spent, the prior tx probably
		/// did make it out after all, so we keep looking for it on chain
		/// instead of failing the action.
		#[serde(default)]
		prior_txid: Option<Txid>,
	},
	/// Offboard tx built by the server and validated by us; our forfeits
	/// are not signed yet — that happens inside the finish step, with
	/// fresh nonces on every attempt, so that this checkpoint stays
	/// value-deterministic across re-drives.
	OffboardTxPrepared {
		offboard_vtxo_ids: Vec<VtxoId>,
		#[serde(with = "bitcoin_ext::serde::encodable")]
		offboard_tx: Transaction,
		/// The server's forfeit cosign nonces from the prepare response;
		/// stable across prepare replays.
		forfeit_cosign_nonces: Vec<musig::PublicNonce>,
		movement_id: MovementId,
	},
	ReadyForBroadcast {
		offboard_vtxo_ids: Vec<VtxoId>,
		#[serde(with = "bitcoin_ext::serde::encodable")]
		signed_offboard_tx: Transaction,
		movement_id: MovementId,
	},
	/// Offboard tx broadcast; waiting for confirmation.
	AwaitingConfirmations {
		offboard_vtxo_ids: Vec<VtxoId>,
		offboard_txid: Txid,
		#[serde(with = "bitcoin_ext::serde::encodable")]
		offboard_tx: Transaction,
		movement_id: MovementId,
		created_at: chrono::DateTime<chrono::Utc>,
	},
	/// Terminal: the offboard was abandoned while everything it held was
	/// still the wallet's own, and only its cleanup is left: ending its
	/// movement, releasing every vtxo it holds and removing its checkpoint.
	///
	/// Written before any of that starts, and nothing leads out of it but
	/// that cleanup, which can run any number of times: a cleanup cut short
	/// by a crash or a failed write is completed by the next drive, sync or
	/// cancel, and the offboard never resumes.
	Abandoned {
		ending: Ending,
		/// Why it was abandoned, as the drive that completes it reports.
		reason: String,
		/// The vtxos a `SendOnchain` split had made for the offboard. Its
		/// movement lists them among those it produced, since they come back
		/// too.
		#[serde(default)]
		split_offboard_vtxo_ids: Vec<VtxoId>,
	},
}

impl Progress {
	/// The name of this phase, as shown to an operator.
	pub fn name(&self) -> &'static str {
		match self {
			Progress::Start => "start",
			Progress::PrepareSplit => "prepare-split",
			Progress::SplitWithArkoor => "split-with-arkoor",
			Progress::SplitRequested => "split-requested",
			Progress::SplitCosigned { .. } => "split-cosigned",
			Progress::ArkoorRegistrationRequired { .. } => "arkoor-registration-required",
			Progress::ReadyForOffboard { .. } => "ready-for-offboard",
			Progress::OffboardTxPrepared { .. } => "offboard-tx-prepared",
			Progress::ReadyForBroadcast { .. } => "ready-for-broadcast",
			Progress::AwaitingConfirmations { .. } => "awaiting-confirmations",
			Progress::Abandoned { .. } => "abandoned",
		}
	}

	/// Why abandoning an offboard in this phase could lose funds, or `None`
	/// when it can be abandoned and everything it holds given back.
	///
	/// No forfeit signature leaves the wallet before the finish step, so up
	/// to [Progress::ReadyForOffboard] every vtxo the action holds is still
	/// the wallet's own: its inputs, or once a `SendOnchain` split has run,
	/// the vtxos the split made. Except while the split itself is under way:
	/// from [Progress::SplitRequested] the server may hold the inputs spent,
	/// and until [Progress::SplitCosigned] has stored what it made in the
	/// wallet, giving them back would lose that. A [Progress::SplitWithArkoor]
	/// an older bark wrote is in the same position. From
	/// [Progress::OffboardTxPrepared] on, a finish request carrying our
	/// forfeit signatures may have reached the server even if its answer was
	/// lost, and the server can then commit the signed tx at any time, making
	/// the forfeits valid: those vtxos must stay locked. A
	/// [Progress::ReadyForOffboard] reached back from a lost finish session
	/// (`prior_txid`) is in the same position.
	///
	/// An offboard already [Progress::Abandoned] has nothing left to lose: a
	/// cancel only completes its cleanup.
	pub fn cancel_refusal(&self) -> Option<&'static str> {
		match self {
			Progress::Start |
			Progress::PrepareSplit |
			Progress::ArkoorRegistrationRequired { .. } |
			Progress::ReadyForOffboard { prior_txid: None, .. } |
			Progress::Abandoned { .. } => None,
			Progress::SplitWithArkoor => Some(
				"it was written by an older bark, which sent its split to the server from \
				this phase, so the server may hold its inputs spent; \
				it is retried until the server's answer is known",
			),
			Progress::SplitRequested => Some(
				"its split may have reached the server, which then holds its inputs spent; \
				it is retried until the server's answer is known",
			),
			Progress::SplitCosigned { .. } => Some(
				"the server cosigned its split, so its inputs are spent; \
				the vtxos the split made are being stored",
			),
			Progress::ReadyForOffboard { prior_txid: Some(_), .. } |
			Progress::OffboardTxPrepared { .. } => Some(
				"its forfeit signatures may already be with the server, \
				which can still commit the offboard tx",
			),
			Progress::ReadyForBroadcast { .. } => Some(
				"the server has signed the offboard tx and holds its forfeit signatures",
			),
			Progress::AwaitingConfirmations { .. } => Some(
				"the offboard tx has been broadcast",
			),
		}
	}

	/// Whether the offboard has been abandoned, with only its cleanup left.
	pub fn is_abandoned(&self) -> bool {
		matches!(self, Progress::Abandoned { .. })
	}

	/// Whether a `SendOnchain` split's cosign request may have reached the
	/// server, with its answer not yet in the wallet.
	fn split_may_be_with_server(&self) -> bool {
		matches!(self, Progress::SplitWithArkoor | Progress::SplitRequested)
	}
}

/// Outcome of a single confirmation check on an `AwaitingConfirmations` offboard.
pub(crate) enum ConfirmationOutcome {
	Confirmed,
	Pending,
	/// The tx hasn't been seen on chain for over
	/// [Config::offboard_lost_tx_grace_period_secs](crate::Config::offboard_lost_tx_grace_period_secs).
	///
	/// We deliberately do NOT cancel the action and release its vtxos:
	/// after finish they are forfeited to the server, so treating them
	/// as spendable again would corrupt the wallet. The action parks
	/// with an error and keeps re-checking the chain on every drive.
	Lost,
}

/// User-level spec passed to [`start_offboard`] describing which
/// flavour of offboard is being launched.
pub enum StartOffboardSpec {
	/// Forfeit whole VTXOs as-is. Caller picks the vtxos; fees are
	/// deducted from the gross amount.
	OffboardWhole { vtxos: Vec<WalletVtxo> },
	/// Send a specific amount on-chain. The wallet picks inputs and
	/// runs an arkoor first to produce an exact-sized vtxo.
	SendOnchain { amount: Amount },
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl WalletAction for Offboard {
	fn id(&self) -> WalletActionId { Offboard::id(self) }

	async fn advance(self, wallet: &Wallet) -> Result<Advance<Self>, AdvanceError> {
		let new_progress = match self.progress.clone() {
			Progress::Start => {
				lock_vtxos(wallet, &self).await?
			},
			Progress::PrepareSplit | Progress::SplitWithArkoor => {
				// The server refuses expired vtxos as arkoor inputs, so don't
				// ask it to split one: end the action instead (an older bark's
				// split only where it left no trace in the wallet).
				if let Some(abandoned) = self.fail_if_expired(wallet).await? {
					return Ok(abandoned);
				}
				// Written before the request goes out, so that once it may
				// have, nothing gives the inputs back.
				Progress::SplitRequested
			},
			Progress::SplitRequested => {
				arkoor_split_offboard(wallet, &self).await?
			},
			Progress::SplitCosigned { offboard_vtxos, change_vtxos } => {
				record_arkoor_split(wallet, &self, &offboard_vtxos, &change_vtxos).await?
			},
			Progress::ArkoorRegistrationRequired { offboard_vtxo_ids, change_vtxo_ids } => {
				register_arkoor_split(wallet, &self, offboard_vtxo_ids, change_vtxo_ids).await?
			},
			Progress::ReadyForOffboard { offboard_vtxo_ids, .. } => {
				prepare_offboard(wallet, &self, offboard_vtxo_ids).await?
			},
			Progress::OffboardTxPrepared {
				offboard_vtxo_ids, offboard_tx, forfeit_cosign_nonces, movement_id
			} => {
				finish_offboard(
					wallet, offboard_vtxo_ids, offboard_tx, forfeit_cosign_nonces, movement_id,
				).await?
			},
			Progress::ReadyForBroadcast { offboard_vtxo_ids, signed_offboard_tx, movement_id } => {
				// Reaching `AwaitingConfirmations` is the user-observable boundary
				// (caller wants the txid back). Park here so the
				// orchestration layer can read the persisted checkpoint
				// without racing the executor past it.
				let progress = broadcast_offboard(
					wallet, offboard_vtxo_ids, signed_offboard_tx, movement_id,
				).await?;
				return Ok(Advance::Park {
					state: Offboard { progress, ..self },
					wake_after: Some(CONFIRMATION_POLL_INTERVAL),
					error: None,
				});
			},
			Progress::AwaitingConfirmations {
				ref offboard_vtxo_ids, offboard_txid, offboard_tx, movement_id, created_at,
			} => {
				return match check_offboard_confirmation(
					wallet, &offboard_tx, created_at,
				).await? {
					ConfirmationOutcome::Confirmed => {
						settle_offboard(
							wallet, offboard_vtxo_ids, movement_id, offboard_txid,
						).await?;
						Ok(Advance::Done)
					},
					ConfirmationOutcome::Pending => {
						Ok(Advance::Park {
							state: self,
							wake_after: Some(CONFIRMATION_POLL_INTERVAL),
							error: None,
						})
					},
					ConfirmationOutcome::Lost => {
						// The forfeits only become valid once the offboard tx
						// confirms (they spend one of its outputs), but the
						// server holds the fully signed tx and can commit it
						// at any time — so the inputs cannot be released.
						let error = anyhow!(
							"offboard tx {} has not been seen on chain since {}; \
							the server can still commit the signed tx, making the \
							forfeits valid, so the inputs stay locked; \
							will keep checking, but manual intervention may be needed",
							offboard_txid, created_at,
						);
						error!("{:#}", error);
						Ok(Advance::Park {
							state: self,
							wake_after: None,
							error: Some(error.into()),
						})
					},
				}
			},
			Progress::Abandoned { ref reason, .. } => {
				release_abandoned_offboard(wallet, &self).await?;
				// The executor removes the checkpoint and reports the reason.
				return Ok(Advance::Failed(anyhow::Error::msg(reason.clone())));
			},
		};

		Ok(Advance::Next(Offboard { progress: new_progress, ..self }))
	}

	async fn on_retry(
		self,
		wallet: &Wallet,
		attempts: u32,
		err: AdvanceError,
	) -> anyhow::Result<Advance<Self>> {
		match self.progress {
			Progress::Start => {
				// Its inputs could not all be locked, so it never started:
				// abandon it, giving back any it did lock.
				let error = anyhow::Error::from(err).context("Unable to lock VTXOs");
				return Ok(Advance::Next(self.abandon(Ending::NotStarted, format!("{:#}", error))));
			},
			Progress::Abandoned { .. } => {
				// Only its cleanup is left, so that is what is retried.
				let delay = attempts.pow(2) * BASE_RETRY_BACKOFF;
				return Ok(Advance::Park { state: self, wake_after: Some(delay), error: Some(err) });
			},
			Progress::PrepareSplit |
			Progress::SplitWithArkoor |
			Progress::SplitRequested |
			Progress::SplitCosigned { .. } |
			Progress::ArkoorRegistrationRequired { .. } |
			Progress::ReadyForOffboard { .. } |
			Progress::OffboardTxPrepared { .. } |
			Progress::ReadyForBroadcast { .. } |
			Progress::AwaitingConfirmations { .. } => {},
		}
		// A step that failed while a vtxo it needs has expired is not worth
		// retrying; end the action if that is still safe.
		match self.fail_if_expired(wallet).await {
			Ok(Some(abandoned)) => return Ok(abandoned),
			Ok(None) => {},
			Err(e) => warn!("offboard {}: could not check its vtxos' expiry: {:#}", self.id, e),
		}
		// Park with backoff like the default, but surface the error: the
		// user-facing offboard call drives UntilParkOrDone and should report
		// what actually failed (e.g. the server being short on confirmed
		// funds), not a generic "parked" message. The checkpoint still
		// persists and the sync loop retries regardless.
		let delay = attempts.pow(2) * BASE_RETRY_BACKOFF;
		Ok(Advance::Park { state: self, wake_after: Some(delay), error: Some(err) })
	}

	async fn on_rejection(
		self,
		wallet: &Wallet,
		error: AdvanceError,
	) -> anyhow::Result<Advance<Self>> {
		match &self.progress {
			// None of these steps asks the server anything.
			Progress::Start |
			Progress::PrepareSplit |
			Progress::SplitWithArkoor |
			Progress::SplitCosigned { .. } |
			Progress::AwaitingConfirmations { .. } |
			Progress::Abandoned { .. } => {
				debug_assert!(false, "server cannot reject here");
				error!("Rejection should be impossible here: {:#}", error);
				Ok(Advance::Park {
					state: self.clone(),
					wake_after: None,
					error: Some(error.into())
				})
			},
			Progress::SplitRequested => {
				// The server refused to cosign the split. That doesn't prove it
				// holds no split of the inputs: this request may repeat one it
				// cosigned, whose answer was lost, and a refusal of the repeat
				// looks like any other. Nor can the refusal prove the inputs
				// unspent, as some prepare refusals do
				// (`rejection_proves_inputs_spendable`): the server has no such
				// refusal for a cosign request. So the inputs stay locked,
				// unless one has expired. The server never splits an expired
				// vtxo, so it never cosigns this split again: the offboard can
				// never complete, and what a cosign whose answer was lost made
				// can never reach the wallet, so keeping the inputs locked
				// saves nothing. Even then the offboard is kept while the
				// wallet shows a trace of a split.
				if let Some(abandoned) = self.abandon_for_expiry(wallet, Some(&error)).await? {
					return Ok(abandoned);
				}
				error!("Server refused the split of offboard {}, which it may already hold \
					cosigned; its inputs stay locked and the split will be requested again: {:#}",
					self.id, error,
				);
				Ok(Advance::Park {
					state: self.clone(),
					wake_after: Some(CONFIRMATION_POLL_INTERVAL),
					error: Some(error),
				})
			},
			Progress::ArkoorRegistrationRequired { offboard_vtxo_ids, .. } => {
				// The split's vtxos are still ours, nothing was forfeited. Once
				// they have expired the server won't take them, so end the
				// action and give them back for a refresh.
				if let Some(abandoned) = self.fail_if_expired(wallet).await? {
					return Ok(abandoned);
				}
				// TODO: should we auto-exit here ?
				error!("Server rejected VTXOs, consider exiting: {:?}", offboard_vtxo_ids);
				Ok(Advance::Park {
					state: self.clone(),
					wake_after: None,
					error: Some(error.into())
				})
			},
			Progress::ReadyForBroadcast {  offboard_vtxo_ids, .. } => {
				// TODO: should we auto-exit here ?
				error!("Server rejected VTXOs, consider exiting: {:?}", offboard_vtxo_ids);
				Ok(Advance::Park {
					state: self.clone(),
					wake_after: None,
					error: Some(error.into())
				})
			},
			Progress::ReadyForOffboard { offboard_vtxo_ids, prior_txid: Some(prior_txid) } => {
				// We already fell back here once from OffboardTxPrepared:
				// our finish session had disappeared and its tx wasn't
				// visible on chain. Now the fresh prepare got rejected too.
				if let Some(progress) = adopt_broadcast_offboard(
					wallet, &self, offboard_vtxo_ids, *prior_txid,
				).await? {
					return Ok(Advance::Next(Offboard { progress, ..self.clone() }));
				}
				if rejection_proves_inputs_spendable(&error) {
					// The server rejected the request itself (e.g. the fee
					// rate we committed to went stale), which it only does
					// after checking the inputs spendable. That proves the
					// prior session died unfinished and nothing of ours is
					// forfeited, so retrying can never succeed and it is
					// safe to cancel the offboard and release the vtxos.
					warn!("Offboard prepare rejected after session loss, cancelling: {:#}", error);
					let reason = format!("{:#}", anyhow::Error::from(error));
					return Ok(Advance::Next(self.abandon(Ending::Failed, reason)));
				}
				// Any other rejection (typically: inputs already spent)
				// makes it likeliest that the prior finish DID go through
				// and our chain source simply lags the server's node. Keep
				// looking for the prior tx; failing here would wrongly
				// release forfeited vtxos as spendable.
				error!("Offboard inputs rejected but prior offboard tx {} is not on chain, \
					will keep looking for it: {:#}", prior_txid, error);
				Ok(Advance::Park {
					state: self.clone(),
					wake_after: Some(CONFIRMATION_POLL_INTERVAL),
					error: Some(error.into()),
				})
			},
			Progress::ReadyForOffboard { prior_txid: None, .. } => {
				// Arkoor are spendable at this point, it is safe to fail here on rejection
				let reason = format!("{:#}", anyhow::Error::from(error));
				Ok(Advance::Next(self.abandon(Ending::Failed, reason)))
			},
			Progress::OffboardTxPrepared { offboard_vtxo_ids, offboard_tx, .. } => {
				// The server no longer holds a session for this offboard
				// (finish sessions only survive the server's session
				// timeout). Either our finish went through and we lost the
				// response — then the tx is on chain and we adopt it — or
				// the session expired unfinished, and it is safe to prepare
				// a fresh one: the expired session's forfeits can never be
				// completed since the server's secret nonces died with it.
				let offboard_txid = offboard_tx.compute_txid();
				if let Some(progress) = adopt_broadcast_offboard(
					wallet, &self, offboard_vtxo_ids, offboard_txid,
				).await? {
					return Ok(Advance::Next(Offboard { progress, ..self.clone() }));
				}
				warn!("Offboard session for tx {} is gone and the tx is not on chain, \
					going back to prepare a fresh session: {:#}", offboard_txid, error);
				let state = Offboard {
					progress: Progress::ReadyForOffboard {
						offboard_vtxo_ids: offboard_vtxo_ids.clone(),
						prior_txid: Some(offboard_txid),
					},
					..self.clone()
				};
				// Park instead of advancing directly so that a repeated
				// rejection can't spin hot, burning a fresh server session
				// (and its UTXO locks) every round trip.
				Ok(Advance::Park {
					state,
					wake_after: Some(CONFIRMATION_POLL_INTERVAL),
					error: None,
				})
			},
		}
	}
}

/// Quotes and validates a whole-coin offboard without locking or signing.
///
/// Structural errors (missing server, too many inputs, duplicate inputs) fail immediately.
/// Fee calculation overflow (`fee = None`) and dust-leaving fees (`fee = Some(fee)`) are
/// returned in the [`Result`] alongside the calculated fee so callers enforcing a fee
/// ceiling can emit a structured fee-policy refusal before spendability validation fails.
pub(crate) async fn price_whole_offboard(
	wallet: &Wallet,
	destination: bitcoin::Address,
	vtxos: Vec<WalletVtxo>,
) -> anyhow::Result<(Option<Amount>, Result<Offboard, String>)> {
	let (srv, ark) = wallet.require_server().await?;
	if vtxos.len() > srv.ark_info().await.max_offboard_inputs {
		bail!(
			"max inputs for offboard is {}, {} were provided",
			srv.ark_info().await.max_offboard_inputs, vtxos.len(),
		);
	}
	let input_vtxo_ids: Vec<VtxoId> = vtxos.iter().map(|v| v.id()).collect();
	let unique = input_vtxo_ids.iter().collect::<HashSet<_>>();
	if input_vtxo_ids.len() != unique.len() {
		bail!("offboard inputs must not contain duplicates");
	}

	let offboard_feerate = srv.offboard_feerate().await?;
	let tip = wallet.inner.chain.tip().await?;
	let destination_spk = destination.script_pubkey();
	let dust = destination_spk.minimal_non_dust();
	let vtxos_amount = vtxos.iter().map(|v| v.amount()).sum::<Amount>();
	let fee = ark.fees.offboard.calculate(
		&destination_spk, vtxos_amount, offboard_feerate,
		vtxos.iter().map(|v| VtxoFeeInfo::from_vtxo_and_tip(v, tip)),
	);
	let Some(fee) = fee else {
		return Ok((None, Err("error calculating offboard fee".to_owned())));
	};
	let net_amount = match fees::validate_and_subtract_fee_min_dust(vtxos_amount, fee, dust) {
		Ok(net) => net,
		Err(e) => return Ok((Some(fee), Err(format!("offboard fee leaves dust: {e:#}")))),
	};
	let id = {
		let bytes: [u8; 16] = rand::random();
		bytes.as_hex().to_string()
	};
	Ok((Some(fee), Ok(Offboard {
		id,
		kind: OffboardKind::OffboardWhole { input_vtxo_ids },
		destination: destination.into_unchecked(),
		onchain_output_amount: net_amount,
		committed_fee: fee,
		committed_fee_rate: offboard_feerate,
		progress: Progress::Start,
	})))
}

/// Build a fresh [`Offboard`] in [`Progress::Start`]: pick inputs (for
/// `SendOnchain`), derive the offboard key (for `SendOnchain`), validate fee/dust
/// constraints, and lock the inputs under the new action id.
///
/// The executor persists the returned state. Idempotent under re-run
/// only if no checkpoint exists yet for this offboard (the caller is
/// responsible for the existence check).
pub(crate) async fn start_offboard(
	wallet: &Wallet,
	destination: bitcoin::Address,
	spec: StartOffboardSpec,
) -> anyhow::Result<Offboard> {
	let (srv, ark) = wallet.require_server().await?;
	let offboard_feerate = srv.offboard_feerate().await?;
	let tip = wallet.inner.chain.tip().await?;
	let destination_spk = destination.script_pubkey();
	let dust = destination_spk.minimal_non_dust();
	let id = {
		let bytes: [u8; 16] = rand::random();
		bytes.as_hex().to_string()
	};

	let (net_amount, fee, kind) = match spec {
		StartOffboardSpec::OffboardWhole { vtxos } => {
			if vtxos.len() > srv.ark_info().await.max_offboard_inputs {
				bail!(
					"max inputs for offboard is {}, {} were provided",
					srv.ark_info().await.max_offboard_inputs, vtxos.len(),
				);
			}
			let vtxos_amount = vtxos.iter().map(|v| v.amount()).sum::<Amount>();
			let fee = ark.fees.offboard.calculate(
				&destination_spk, vtxos_amount, offboard_feerate,
				vtxos.iter().map(|v| VtxoFeeInfo::from_vtxo_and_tip(v, tip)),
			).context("error calculating offboard fee")?;
			let net_amount = fees::validate_and_subtract_fee_min_dust(vtxos_amount, fee, dust)
				.context("offboard fee leaves dust")?;

			(net_amount, fee, OffboardKind::OffboardWhole {
				input_vtxo_ids: vtxos.iter().map(|v| v.id()).collect(),
			})
		},
		StartOffboardSpec::SendOnchain { amount } => {
			if amount < dust {
				bail!("the minimum you can send to {} is {}", destination, dust);
			}
			// The inputs go through an arkoor split first, and the server
			// refuses expired vtxos as arkoor inputs: an expired one would hold
			// the offboard up until it ends, so leave them to a refresh.
			let (vtxos, fee) = wallet.spend_input_selection().await?
				.max_inputs(srv.ark_info().await.max_offboard_inputs)
				.expires_after(tip)
				.fee_scheme(tip, |a, v| {
					ark.fees.offboard.calculate(&destination_spk, a, offboard_feerate, v)
						.ok_or_else(|| anyhow!("failed to calculate offboard fee for {}", a))
				})
				.select(wallet.spendable_vtxos().await?, amount)?;

			let (_, arkoor_key_index) = wallet.derive_store_next_keypair().await
				.context("failed to create new keypair")?;
			let (_, change_key_index) = wallet.derive_store_next_keypair().await
				.context("failed to create new change keypair")?;

			let input_total = vtxos.iter().map(|v| v.amount()).sum::<Amount>();
			let change = input_total.checked_sub(amount + fee)
				.context("selected inputs don't cover amount plus fee")?;

			(amount, fee, OffboardKind::SendOnchain {
				input_vtxo_ids: vtxos.iter().map(|v| v.id()).collect(),
				arkoor_key_index,
				change_key_index,
				change_pieces: Some(split_change_amount(
					change, amount + fee, wallet.config().change_vtxo_split_factor,
				)),
			})
		},
	};

	// Duplicate inputs would break forfeit signing (one nonce per input) and
	// are rejected by the server; catch them before we lock anything.
	let input_vtxo_ids_len = kind.vtxo_ids().len();
	let unique = kind.vtxo_ids().iter().collect::<HashSet<_>>();
	if input_vtxo_ids_len != unique.len() {
		bail!("offboard inputs must not contain duplicates");
	}

	Ok(Offboard {
		id,
		kind,
		destination: destination.into_unchecked(),
		onchain_output_amount: net_amount,
		committed_fee: fee,
		committed_fee_rate: offboard_feerate,
		progress: Progress::Start,
	})
}

/// Locks the VTXOs, ready for the next step which differs based on the [OffboardKind].
async fn lock_vtxos(
	wallet: &Wallet,
	action: &Offboard,
) -> Result<Progress, AdvanceError> {
	wallet.lock_vtxos(
		action.kind.vtxo_ids(),
		Some(VtxoLockHolder::Action { id: action.id.clone() }),
	).await?;
	match &action.kind {
		OffboardKind::OffboardWhole { input_vtxo_ids } => {
			Ok(Progress::ReadyForOffboard {
				offboard_vtxo_ids: input_vtxo_ids.clone(),
				prior_txid: None,
			})
		},
		OffboardKind::SendOnchain { .. } => {
			Ok(Progress::PrepareSplit)
		},
	}
}

/// `SplitRequested -> SplitCosigned`: have the server cosign the split of the inputs into an
/// exact-sized offboard vtxo plus change.
///
/// Changes nothing in the wallet: the signed vtxos go into the checkpoint the executor writes
/// next, and [record_arkoor_split] stores them from there.
async fn arkoor_split_offboard(
	wallet: &Wallet,
	action: &Offboard,
) -> Result<Progress, AdvanceError> {
	let OffboardKind::SendOnchain {
		input_vtxo_ids, arkoor_key_index, change_key_index, change_pieces,
	} = &action.kind
	else {
		return Err(anyhow!("arkoor_split_offboard called for non-SendOnchain kind").into());
	};

	let mut inputs = Vec::with_capacity(input_vtxo_ids.len());
	for id in input_vtxo_ids {
		inputs.push(wallet.get_vtxo_by_id(*id).await
			.context("failed to load offboard input vtxo")?);
	}

	// VTXO creation is deterministic and idempotent due to the previously derived keypairs.
	let required_amount = action.onchain_output_amount + action.committed_fee;
	let keypair = wallet.peek_keypair(*arkoor_key_index).await
		.context("failed to load keypair for offboard action")?;
	let change_keypair = wallet.peek_keypair(*change_key_index).await
		.context("failed to load change keypair for offboard action")?;
	let split_destination = ArkoorDestination {
		total_amount: required_amount,
		policy: VtxoPolicy::new_pubkey(keypair.public_key()),
	};
	let arkoor = wallet
		.create_checkpointed_arkoor_with_vtxos(
			split_destination, inputs.into_iter(), change_keypair, change_pieces.clone(),
		)
		.await
		.map_err(|e| match e {
			// Keep the server's answer typed so that a refusal reaches
			// `on_rejection` and ends the action, rather than being retried
			// for ever as an opaque error.
			ArkoorCreateError::Cosign(status) => AdvanceError::Server(status),
			ArkoorCreateError::Other(e) => {
				AdvanceError::Other(e.context("error preparing offboard vtxos with arkoor"))
			},
		})?;

	Ok(Progress::SplitCosigned { offboard_vtxos: arkoor.created, change_vtxos: arkoor.change })
}

/// `SplitCosigned -> ArkoorRegistrationRequired`: store the vtxos the split made, mark its
/// inputs spent and record the `SendOnchain` movement. Every write is idempotent, and none
/// needs the server, so an interrupted step is completed by the next drive.
async fn record_arkoor_split(
	wallet: &Wallet,
	action: &Offboard,
	offboard_vtxos: &[Vtxo<Full>],
	change_vtxos: &[Vtxo<Full>],
) -> Result<Progress, AdvanceError> {
	let OffboardKind::SendOnchain { input_vtxo_ids, .. } = &action.kind else {
		return Err(anyhow!("record_arkoor_split called for non-SendOnchain kind").into());
	};

	// The server has marked our VTXOs as spent, so we must update accordingly.
	// Both the offboard vtxo and the change are held under the action until
	// the registration step registers their tx chains with the server; only
	// then is the change released as spendable (the offboard vtxo stays
	// locked until it is forfeited). They are stored before the inputs are
	// marked spent, so that at no point does the wallet hold neither.
	wallet.store_locked_vtxos(
		change_vtxos,
		Some(VtxoLockHolder::Action { id: action.id.clone() }),
	).await.context("error storing change vtxos from preparatory arkoor")?;
	wallet.store_locked_vtxos(
		offboard_vtxos,
		Some(VtxoLockHolder::Action { id: action.id.clone() }),
	).await.context("error storing offboard vtxos from preparatory arkoor")?;
	wallet.mark_vtxos_as_spent(input_vtxo_ids).await
		.context("error marking offboard inputs as spent")?;

	// Create the movement early since we just performed an operation.
	let offboard_vtxo_ids = offboard_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>();
	let change_vtxo_ids = change_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>();
	get_or_create_movement(
		wallet, action, &offboard_vtxo_ids, change_vtxo_ids.iter().copied(),
	).await?;

	Ok(Progress::ArkoorRegistrationRequired { offboard_vtxo_ids, change_vtxo_ids })
}

/// Registers the new arkoor VTXOs (both the offboard vtxos and the change)
/// with the server, then releases the change as spendable. The offboard
/// vtxos stay locked until they are forfeited.
async fn register_arkoor_split(
	wallet: &Wallet,
	action: &Offboard,
	offboard_vtxo_ids: Vec<VtxoId>,
	change_vtxo_ids: Vec<VtxoId>,
) -> Result<Progress, AdvanceError> {
	let to_register = offboard_vtxo_ids.iter().chain(&change_vtxo_ids).copied().collect::<Vec<_>>();
	let full_vtxos = wallet.inner.db.get_full_vtxos(&to_register).await
		.context("failed to hydrate arkoor split vtxos")?;

	wallet.register_vtxo_transactions_with_server(&full_vtxos).await
		.context("failed to register arkoor split vtxo transactions with server")?;

	// Registration succeeded, so the change is safe to spend now.
	wallet.unlock_vtxos(
		&change_vtxo_ids,
		Some(VtxoLockHolder::Action { id: action.id.clone() }),
	).await.context("failed to unlock change vtxos after registration")?;

	Ok(Progress::ReadyForOffboard { offboard_vtxo_ids, prior_txid: None })
}

/// `ReadyForOffboard -> OffboardTxPrepared`: have the server build the
/// offboard tx, validate it and record the movement (for `SendOnchain`
/// it already exists from the arkoor split).
///
/// Server-side `prepare_offboard` is idempotent as long as we re-send the exact same request
/// (inputs, amounts, fee rate): the server replays its pending session, returning the same
/// unsigned tx and the same cosign nonces.
async fn prepare_offboard(
	wallet: &Wallet,
	action: &Offboard,
	mut offboard_vtxo_ids: Vec<VtxoId>,
) -> Result<Progress, AdvanceError> {
	let (mut srv, _) = wallet.require_server().await?;

	// Ensure the request remains deterministic and thus reentrant by sorting the offboard inputs.
	offboard_vtxo_ids.sort_unstable();
	debug_assert!(
		offboard_vtxo_ids.windows(2).all(|w| w[0] != w[1]),
		"offboard inputs must not contain duplicates",
	);
	let vtxos = wallet.inner.db.get_wallet_vtxos(&offboard_vtxo_ids).await
		.context("failed to load offboard input vtxos")?;
	debug_assert!(
		vtxos.iter().map(|v| v.id()).eq(offboard_vtxo_ids.iter().copied()),
		"get_wallet_vtxos should return inputs in the exact same order",
	);

	// Build the request, we can skip recalculating fees because the user already committed to a
	// fee structure, the server will reject invalid fees so we can safely unlock our inputs if
	// our numbers differ later on. This will fail the payment and the user can try again if they
	// find the new fees acceptable.
	let destination = action.check_destination(wallet.network().await?)?;
	let destination_spk = destination.script_pubkey();
	let req = OffboardRequest {
		script_pubkey: destination_spk,
		net_amount: action.onchain_output_amount,
		deduct_fees_from_gross_amount: action.kind.deduct_fees_from_gross_amount(),
		fee_rate: action.committed_fee_rate,
	};
	let attestation = {
		let mut attestations = Vec::with_capacity(vtxos.len());
		for v in &vtxos {
			let key = wallet.get_vtxo_key(v).await?;
			let att = OffboardRequestAttestation::new(&req, &offboard_vtxo_ids, &key).serialize();
			attestations.push(att);
		}
		attestations
	};

	// Finally, we can make the request; this is idempotent ONLY if our request is deterministic. If
	// the server rejects this, we can safely unlock our funds.
	let prep_resp = srv.client.prepare_offboard(protos::PrepareOffboardRequest {
		offboard: Some(req.clone().into()),
		input_vtxo_ids: offboard_vtxo_ids.iter()
			.map(|id| id.to_bytes().to_vec())
			.collect(),
		attestation,
	}).await.map_err(AdvanceError::Server)?.into_inner();

	let unsigned_tx = bitcoin::consensus::deserialize::<Transaction>(&prep_resp.offboard_tx)
		.with_context(|| format!("received invalid unsigned offboard tx from server: {}",
			prep_resp.offboard_tx.as_hex(),
		))?;
	let offboard_txid = unsigned_tx.compute_txid();
	let ctx = OffboardForfeitContext::new(&vtxos, &unsigned_tx)
		.context("no offboard inputs")?;
	ctx.validate_offboard_tx(&req).context("received invalid offboard tx from server")?;
	info!("Received unsigned offboard tx {} from server", offboard_txid);

	// A replayed prepare returns the same cosign nonces, so this
	// checkpoint is identical no matter how often the step re-runs.
	let forfeit_cosign_nonces = prep_resp.forfeit_cosign_nonces.into_iter().map(|n| {
		musig::PublicNonce::from_bytes(&n)
			.context("received invalid public cosign nonce from server")
	}).collect::<anyhow::Result<Vec<_>>>()?;

	// Signing needs one nonce per input, so a response carrying any other
	// number is unusable. Reject it here, before the checkpoint below makes
	// it durable: a persisted mismatch would fail this action on every
	// re-drive, and taking the sync loop's offboard step down with it stops
	// the steps that run after it from ever being reached.
	OffboardForfeitError::check_count(
		"forfeit cosign nonces", vtxos.len(), forfeit_cosign_nonces.len(),
	).context("invalid prepare_offboard response from server")?;

	// We can safely ignore the change in the movement because `SendOnchain` has already had a
	// movement created for it.
	let movement_id = get_or_create_movement(
		wallet, action, &offboard_vtxo_ids, iter::empty::<VtxoId>(),
	).await?;
	Ok(Progress::OffboardTxPrepared {
		offboard_vtxo_ids,
		offboard_tx: unsigned_tx,
		forfeit_cosign_nonces,
		movement_id,
	})
}

/// `OffboardTxPrepared -> ReadyForBroadcast`: sign our forfeits and trade
/// them for the server-signed offboard tx, WITHOUT broadcasting it
/// ([`broadcast_offboard`] does that).
///
/// The forfeits are signed here, with fresh nonces on every attempt:
/// re-signing the same message with a new random nonce is safe, and
/// keeping signatures out of the checkpoint keeps the prepared state
/// value-deterministic across re-drives. A retry can thus carry different
/// signatures than the attempt the server completed; the server replays
/// its response by txid, so this is re-entrant while the session lives.
/// Once the session is gone, the resulting rejection is recovered in
/// `on_rejection`.
async fn finish_offboard(
	wallet: &Wallet,
	offboard_vtxo_ids: Vec<VtxoId>,
	offboard_tx: Transaction,
	server_forfeit_cosign_nonces: Vec<musig::PublicNonce>,
	movement_id: MovementId,
) -> Result<Progress, AdvanceError> {
	let (mut srv, _) = wallet.require_server().await?;

	let full_inputs = wallet.inner.db.get_full_vtxos(&offboard_vtxo_ids).await
		.context("failed to hydrate offboard input vtxos")?;
	debug_assert!(
		full_inputs.iter().map(|v| v.id()).eq(offboard_vtxo_ids.iter().copied()),
		"get_full_vtxos should return inputs in the exact same order",
	);
	let mut vtxo_keys = Vec::with_capacity(full_inputs.len());
	for v in &full_inputs {
		vtxo_keys.push(wallet.get_vtxo_key(v).await?);
	}
	let ctx = OffboardForfeitContext::new(&full_inputs, &offboard_tx)
		.context("no offboard inputs")?;
	// `prepare_offboard` refuses to checkpoint a mismatched nonce count, so
	// only a checkpoint written by a bark that predates that check can land
	// here. Fail the drive rather than panic: a panic would take down the
	// sync task and every step queued behind this one.
	let sigs = ctx.user_sign_forfeits(&vtxo_keys, &server_forfeit_cosign_nonces)
		.context("stored offboard has an unusable set of forfeit cosign nonces")?;

	let offboard_txid = offboard_tx.compute_txid();
	let finish_resp = srv.client.finish_offboard(protos::FinishOffboardRequest {
		offboard_txid: offboard_txid.as_byte_array().to_vec(),
		user_nonces: sigs.public_nonces.iter()
			.map(|n| n.serialize().to_vec())
			.collect(),
		partial_signatures: sigs.partial_signatures.iter()
			.map(|s| s.serialize().to_vec())
			.collect(),
	}).await.map_err(AdvanceError::Server)?.into_inner();

	let signed_offboard_tx = bitcoin::consensus::deserialize::<Transaction>(
		&finish_resp.signed_offboard_tx,
	).with_context(|| format!(
		"received invalid offboard tx from server: {}", finish_resp.signed_offboard_tx.as_hex(),
	))?;
	if signed_offboard_tx.compute_txid() != offboard_txid {
		return Err(anyhow!("Signed offboard tx received from server is different from \
			unsigned tx we forfeited for: unsigned={}, signed={}",
			serialize_hex(&offboard_tx), finish_resp.signed_offboard_tx.as_hex(),
		).into());
	}
	// The txid pins everything except the witnesses, so checking every
	// input carries one is all that remains to prove the server signed
	// the tx. The signatures themselves can't be validated: the inputs
	// spend the server's own wallet utxos, whose prevouts we don't have.
	if signed_offboard_tx.input.iter().any(|i| i.witness.is_empty() && i.script_sig.is_empty()) {
		return Err(anyhow!("Signed offboard tx received from server has an unsigned input: {}",
			finish_resp.signed_offboard_tx.as_hex(),
		).into());
	}

	wallet.inner.movements.update_movement(
		movement_id,
		MovementUpdate::new().metadata(OffboardMovement::metadata(&signed_offboard_tx)),
	).await.context("failed to update movement with offboard tx")?;

	Ok(Progress::ReadyForBroadcast { offboard_vtxo_ids, signed_offboard_tx, movement_id })
}

/// Whether a server rejection of a prepare request proves the input
/// vtxos were still spendable when the server processed it.
///
/// Only for `prepare_offboard`: a split's cosign request has no refusal that
/// proves this.
///
/// The server validates the request parameters (fee rate freshness,
/// amounts, the address blocklist) only after its input spendability
/// check, so these rejections can only be raised for unspent inputs.
/// Matching is conservative: anything unrecognized returns false, so
/// callers fall back to the behavior that is safe for spent inputs.
fn rejection_proves_inputs_spendable(error: &AdvanceError) -> bool {
	let AdvanceError::Server(status) = error else {
		return false;
	};
	// TODO: We need to formalize server errors more, perhaps with a dedicated error code system.
	let msg = status.message();
	msg.contains("fee rate is no longer valid")
		|| msg.contains("does not match expected amount")
		|| msg.contains("output address is blocked")
}

/// Check whether the offboard tx made it to the mempool or chain even
/// though the server no longer holds a session for it (the server also
/// broadcasts the tx itself after a successful finish). If so, return an
/// [Progress::AwaitingConfirmations] adopting the broadcast tx.
///
/// Used by rejection recovery, so it must be re-entrant; it only reads
/// the chain and (re-)uses the movement keyed by the action id.
async fn adopt_broadcast_offboard(
	wallet: &Wallet,
	action: &Offboard,
	offboard_vtxo_ids: &Vec<VtxoId>,
	offboard_txid: Txid,
) -> anyhow::Result<Option<Progress>> {
	let tx = wallet.inner.chain.get_tx(&offboard_txid).await
		.with_context(|| format!("failed to look up offboard tx {} on chain", offboard_txid))?;
	let Some(offboard_tx) = tx else {
		return Ok(None);
	};

	info!("Found offboard tx {} on chain, adopting it", offboard_txid);
	let movement_id = get_or_create_movement(
		wallet, action, offboard_vtxo_ids, iter::empty::<VtxoId>(),
	).await?;
	Ok(Some(Progress::AwaitingConfirmations {
		offboard_vtxo_ids: offboard_vtxo_ids.to_vec(),
		offboard_txid,
		offboard_tx,
		movement_id,
		created_at: chrono::Utc::now(),
	}))
}

/// `ReadyForBroadcast -> AwaitingConfirmations`: publish the signed offboard tx to chain.
/// Idempotent: re-broadcasting a tx already in mempool/chain is a no-op.
async fn broadcast_offboard(
	wallet: &Wallet,
	offboard_vtxo_ids: Vec<VtxoId>,
	offboard_tx: Transaction,
	movement_id: MovementId,
) -> Result<Progress, AdvanceError> {
	let offboard_txid = offboard_tx.compute_txid();
	wallet.inner.chain.broadcast_tx(&offboard_tx).await.with_context(|| format!(
		"error broadcasting offboard tx {}", offboard_txid,
	))?;
	Ok(Progress::AwaitingConfirmations {
		offboard_vtxo_ids,
		offboard_txid,
		offboard_tx,
		movement_id,
		created_at: chrono::Utc::now(),
	})
}

/// `AwaitingConfirmations -> Done`: mark the forfeited vtxos as spent and
/// finalise the movement. Only called once the caller has established that
/// the tx has enough confirmations (or zero confs are required and the tx
/// is in the mempool).
async fn settle_offboard(
	wallet: &Wallet,
	offboard_vtxo_ids: &[VtxoId],
	movement_id: MovementId,
	offboard_txid: Txid,
) -> anyhow::Result<()> {
	info!("Offboard tx {} confirmed, finalizing movement {}",
		offboard_txid, movement_id);

	// The vtxos MUST all be Spent before the executor sees Done: Done
	// releases anything still locked by the action back to Spendable, and
	// these vtxos are forfeited to the server. So a failure here has to
	// propagate and retry the step rather than fall through. Spent is
	// allowed as an old state so a re-driven settle is a no-op.
	wallet.inner.db.update_vtxo_states_checked(
		offboard_vtxo_ids,
		VtxoState::Spent,
		&[VtxoStateKind::Locked, VtxoStateKind::Spent],
	).await.context("failed to mark offboard vtxos as spent")?;

	wallet.inner.movements.finish_movement(movement_id, MovementStatus::Successful).await
		.context("failed to finish offboard movement")?;
	Ok(())
}

/// Look up the current confirmation status for an offboard tx and
/// collapse it to a `ConfirmationOutcome`.
async fn check_offboard_confirmation(
	wallet: &Wallet,
	offboard_tx: &Transaction,
	created_at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<ConfirmationOutcome> {
	let offboard_txid = offboard_tx.compute_txid();
	let required_confs = wallet.inner.config.offboard_required_confirmations;
	let current_height = wallet.inner.chain.tip().await
		.context("error fetching chain tip")?;
	let status = wallet.inner.chain.tx_status(offboard_txid).await;

	match status {
		Ok(TxStatus::Confirmed(block_ref)) => {
			let confs = current_height - (block_ref.height - 1);
			if confs >= required_confs as BlockHeight {
				Ok(ConfirmationOutcome::Confirmed)
			} else {
				trace!(
					"Offboard tx {} has {}/{} confirmations, waiting...",
					offboard_txid, confs, required_confs,
				);
				Ok(ConfirmationOutcome::Pending)
			}
		},
		Ok(TxStatus::Mempool) => {
			if required_confs == 0 {
				Ok(ConfirmationOutcome::Confirmed)
			} else {
				trace!("Offboard tx {} still in mempool, waiting...", offboard_txid);
				Ok(ConfirmationOutcome::Pending)
			}
		},
		Ok(TxStatus::NotFound) => {
			let age = chrono::Utc::now() - created_at;
			let grace_period = chrono::Duration::seconds(
				wallet.inner.config.offboard_lost_tx_grace_period_secs as i64,
			);
			if age > grace_period {
				return Ok(ConfirmationOutcome::Lost);
			}
			trace!("Offboard tx {} not found — re-broadcasting...", offboard_txid);
			wallet.inner.chain.broadcast_tx(&offboard_tx).await.with_context(|| format!(
				"error broadcasting offboard tx {}", offboard_txid,
			))?;
			Ok(ConfirmationOutcome::Pending)
		},
		Err(e) => {
			warn!("Failed to check status of offboard tx {}: {:#}", offboard_txid, e);
			Ok(ConfirmationOutcome::Pending)
		},
	}
}

/// Creates a movement for the offboard action based on the [OffboardKind].
async fn get_or_create_movement(
	wallet: &Wallet,
	action: &Offboard,
	offboard_vtxo_ids: &Vec<VtxoId>,
	change: impl IntoIterator<Item = impl VtxoRef>,
) -> anyhow::Result<MovementId> {
	let destination = action.check_destination(wallet.network().await?)?;
	let net = action.onchain_output_amount;
	let required = net.checked_add(action.committed_fee).context("overflow")?;
	match &action.kind {
		OffboardKind::OffboardWhole { .. } => {
			let effective_amt = -SignedAmount::try_from(required)
				.context("can't have this many vtxo sats")?;
			wallet.inner.movements.get_or_create_movement_with_action(
				Subsystem::OFFBOARD,
				OffboardMovement::Offboard.to_string(),
				&action.id,
				MovementUpdate::new()
					.intended_balance(effective_amt)
					.effective_balance(effective_amt)
					.fee(action.committed_fee)
					.consumed_vtxos(offboard_vtxo_ids)
					.sent_to([MovementDestination::bitcoin(destination, net)]),
			).await.context("failed to create offboard movement")
		},
		OffboardKind::SendOnchain { input_vtxo_ids, .. } => {
			wallet.inner.movements.get_or_create_movement_with_action(
				Subsystem::OFFBOARD,
				OffboardMovement::SendOnchain.to_string(),
				&action.id,
				MovementUpdate::new()
					.intended_balance(-net.to_signed().context("amount out of range")?)
					.effective_balance(-required.to_signed().context("required amount out of range")?)
					.fee(action.committed_fee)
					.consumed_vtxos(input_vtxo_ids)
					.produced_vtxos(change)
					.metadata([(
						"offboard_vtxos".into(),
						serde_json::to_value(offboard_vtxo_ids).expect("offboard_vtxos can serde"),
					)])
					.sent_to([MovementDestination::bitcoin(destination, net)]),
			).await.context("failed to create send-onchain movement")
		}
	}
}

/// Finish the movement of an [Progress::Abandoned] offboard as its [Ending] says;
/// callers follow up with [Wallet::stop_wallet_action] under the action's lock guard
/// to release its held vtxos and remove its checkpoint.
///
/// Can run any number of times, and an interrupted run is completed by the next: a movement
/// that has already ended is left as it is.
async fn release_abandoned_offboard(wallet: &Wallet, action: &Offboard) -> anyhow::Result<()> {
	let Progress::Abandoned { ending, split_offboard_vtxo_ids, .. } = &action.progress else {
		bail!("offboard {} is not abandoned but in phase {}", action.id, action.progress.name());
	};
	if let Some(status) = ending.movement_status() {
		end_offboard_movement(wallet, action, status, split_offboard_vtxo_ids).await?;
	}
	Ok(())
}

/// End the action's movement with `status` (failed, or canceled by its owner), unless it has
/// already ended; without this, removing the checkpoint leaves the movement pending forever.
///
/// The movement is keyed by the action id, so an attempt that had already created one
/// (`SendOnchain` after its arkoor, `OffboardWhole` after prepare) finds it back; an attempt
/// that hadn't gets a movement recording what it tried to do. Both make this re-entrant.
async fn end_offboard_movement(
	wallet: &Wallet,
	action: &Offboard,
	status: MovementStatus,
	split_offboard_vtxo_ids: &[VtxoId],
) -> anyhow::Result<()> {
	let offboard_vtxo_ids = action.kind.vtxo_ids();
	let movement_id = get_or_create_movement(
		wallet, action, offboard_vtxo_ids, iter::empty::<VtxoId>(),
	).await?;
	let movement = wallet.inner.db.get_movement_by_id(movement_id).await
		.with_context(|| format!("failed to load movement of offboard {}", action.id))?;
	if movement.status != MovementStatus::Pending {
		// An earlier, interrupted cleanup ended it.
		return Ok(());
	}
	// The balance didn't actually change: we only abandon an offboard where no
	// forfeit was signed and nothing was broadcast, so every vtxo the action
	// locked goes back to spendable, the vtxos a split made for the offboard
	// included.
	let mut update = MovementUpdate::new().effective_balance(SignedAmount::ZERO);
	if !split_offboard_vtxo_ids.is_empty() {
		update = update.produced_vtxos(split_offboard_vtxo_ids);
	}
	wallet.inner.movements.finish_movement_with_update(movement_id, status, update).await
		.with_context(|| format!("failed to mark offboard movement as {}", status.as_str()))
}

/// Cancel a pending offboard by hand: record its movement as canceled, give
/// back every vtxo it holds (they become spendable again) and remove its
/// checkpoint, so it is never driven again.
///
/// The offboard first enters [Progress::Abandoned], written before anything
/// else changes, so a cancel cut short is completed by the next drive, sync
/// or cancel rather than resuming the offboard; an error here means just
/// that. Cancelling an offboard already abandoned only completes its cleanup,
/// keeping how it ended, and says so ([CancelOutcome::CleanupCompleted]).
///
/// Refused, changing nothing, once the offboard is where its vtxos may be the
/// server's ([Progress::cancel_refusal]). `guard` is the action's lock, so
/// that no drive of it runs alongside, and `action` its checkpoint as read
/// under it.
pub(crate) async fn cancel_offboard(
	wallet: &Wallet,
	action: &Offboard,
	guard: &ActionLockGuard,
) -> anyhow::Result<CancelOutcome> {
	ensure!(*guard.id() == action.id,
		"offboard {} canceled under the lock of action {}", action.id, guard.id(),
	);
	if let Some(reason) = action.progress.cancel_refusal() {
		bail!("offboard {} cannot be cancelled in phase {}: {}",
			action.id, action.progress.name(), reason,
		);
	}
	let (abandoned, outcome) = match &action.progress {
		Progress::Abandoned { ending, .. } => {
			(action.clone(), CancelOutcome::CleanupCompleted { ending: *ending })
		},
		_ => {
			let abandoned = action.abandon(
				Ending::Canceled, format!("offboard {} was canceled by its owner", action.id),
			);
			wallet.inner.db.upsert_wallet_action_checkpoint(&abandoned.id, &abandoned.clone().into())
				.await.with_context(|| format!("failed to mark offboard {} canceled", action.id))?;
			(abandoned, CancelOutcome::Canceled)
		},
	};
	release_abandoned_offboard(wallet, &abandoned).await?;
	wallet.stop_wallet_action(guard).await
		.with_context(|| format!("failed to remove offboard {}", action.id))?;
	match outcome {
		CancelOutcome::CleanupCompleted { ending } => info!(
			"Offboard {} had already ended ({:?}); its cleanup is complete and the vtxos \
			it held are spendable again", action.id, ending,
		),
		CancelOutcome::Canceled => info!(
			"Offboard {} canceled in phase {}; the vtxos it held are spendable again",
			action.id, action.progress.name(),
		),
	}
	Ok(outcome)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod test {
	use std::sync::Arc;

	use bitcoin::{Network, ScriptBuf, Sequence, TxIn, TxOut, Witness};
	use bitcoin::locktime::absolute::LockTime;
	use bitcoin::transaction::Version;

	use ark::test_util::dummy::DummyTestVtxoSpec;

	use crate::actions::DriveMode;
	use crate::movement::Movement;
	use crate::persist::adaptor::{partition, StorageAdaptorWrapper};
	use crate::persist::adaptor::faulty::{fail_writes, Faults, FaultyStore};

	use super::*;

	/// The chain tip every test wallet sits at.
	const TIP: BlockHeight = 1_000;
	/// The id of the offboard the testnet faucet's wallet retried for ever.
	const ID: &str = "3fe270dc45b64826d9082b4af252f31a";

	/// A vtxo of `sats` expiring at `expiry_height`. Distinct amount and
	/// expiry pairs make distinct vtxos.
	fn vtxo(sats: u64, expiry_height: BlockHeight) -> Vtxo<Full> {
		let fee = Amount::from_sat(330);
		DummyTestVtxoSpec {
			amount: Amount::from_sat(sats) + fee,
			fee,
			expiry_height,
			..Default::default()
		}.build().1
	}

	/// An expired vtxo, and one that is not, as the faucet's wallet held.
	fn faucet_coins() -> (Vtxo<Full>, Vtxo<Full>) {
		(vtxo(233_339, TIP - 20), vtxo(19_532, TIP + 500))
	}

	async fn wallet() -> Wallet {
		Wallet::new_for_test(Arc::new(StorageAdaptorWrapper::new_memory()), TIP).await
	}

	/// A test wallet over a [FaultyStore], and the switch for its faults.
	async fn faulty_wallet() -> (Wallet, Faults) {
		let (store, faults) = FaultyStore::new();
		let wallet = Wallet::new_for_test(Arc::new(StorageAdaptorWrapper::new(store)), TIP).await;
		(wallet, faults)
	}

	fn held_by(id: &str) -> VtxoState {
		VtxoState::Locked { holder: Some(VtxoLockHolder::Action { id: id.to_owned() }) }
	}

	/// Store `vtxos` locked by action `id`, as its lock step leaves them.
	async fn store_locked(wallet: &Wallet, vtxos: &[&Vtxo<Full>], id: &str) {
		wallet.store_vtxos(vtxos.iter().copied(), &held_by(id)).await.unwrap();
	}

	async fn state(wallet: &Wallet, vtxo: &Vtxo<Full>) -> VtxoState {
		wallet.inner.db.get_wallet_vtxo(vtxo.id()).await.unwrap().unwrap().state
	}

	fn ids(vtxos: &[&Vtxo<Full>]) -> Vec<VtxoId> {
		vtxos.iter().map(|v| v.id()).collect()
	}

	fn send_onchain(inputs: &[&Vtxo<Full>]) -> OffboardKind {
		OffboardKind::SendOnchain {
			input_vtxo_ids: ids(inputs),
			arkoor_key_index: 0,
			change_key_index: 1,
			change_pieces: None,
		}
	}

	fn offboard_whole(inputs: &[&Vtxo<Full>]) -> OffboardKind {
		OffboardKind::OffboardWhole { input_vtxo_ids: ids(inputs) }
	}

	fn offboard(kind: OffboardKind, progress: Progress) -> Offboard {
		let destination = bitcoin::Address::p2wsh(&ScriptBuf::new(), Network::Regtest);
		Offboard {
			id: ID.to_owned(),
			destination: destination.into_unchecked(),
			onchain_output_amount: Amount::from_sat(200_000),
			committed_fee: Amount::from_sat(1_000),
			committed_fee_rate: FeeRate::from_sat_per_vb_u32(1),
			kind,
			progress,
		}
	}

	async fn persist(wallet: &Wallet, action: &Offboard) {
		wallet.inner.db.upsert_wallet_action_checkpoint(&action.id, &action.clone().into())
			.await.unwrap();
	}

	/// The offboard's checkpoint, if it is still pending.
	async fn checkpoint(wallet: &Wallet) -> Option<Offboard> {
		wallet.offboard_checkpoint(&ID.to_owned()).await.unwrap()
	}

	/// The checkpoint of an offboard that must have been abandoned, ending as
	/// `ending`, and not yet cleaned up.
	async fn assert_abandoned(wallet: &Wallet, ending: Ending) {
		match checkpoint(wallet).await.map(|o| o.progress) {
			Some(Progress::Abandoned { ending: e, .. }) => assert_eq!(e, ending),
			other => panic!("expected an abandoned offboard, found {:?}", other),
		}
	}

	fn ready(inputs: &[&Vtxo<Full>]) -> Progress {
		Progress::ReadyForOffboard { offboard_vtxo_ids: ids(inputs), prior_txid: None }
	}

	fn dummy_tx() -> Transaction {
		Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn {
				previous_output: bitcoin::OutPoint::null(),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut {
				value: Amount::from_sat(200_000),
				script_pubkey: ScriptBuf::new_op_return(&[0u8; 4]),
			}],
		}
	}

	/// Every phase an offboard of `inputs` can be in, in order.
	fn every_phase(inputs: &[&Vtxo<Full>]) -> Vec<Progress> {
		let ids = ids(inputs);
		let tx = dummy_tx();
		vec![
			Progress::Start,
			Progress::PrepareSplit,
			Progress::SplitWithArkoor,
			Progress::SplitRequested,
			Progress::SplitCosigned {
				offboard_vtxos: inputs.iter().map(|v| (*v).clone()).collect(),
				change_vtxos: vec![],
			},
			Progress::ArkoorRegistrationRequired {
				offboard_vtxo_ids: ids.clone(), change_vtxo_ids: vec![],
			},
			Progress::ReadyForOffboard { offboard_vtxo_ids: ids.clone(), prior_txid: None },
			Progress::ReadyForOffboard {
				offboard_vtxo_ids: ids.clone(), prior_txid: Some(tx.compute_txid()),
			},
			Progress::OffboardTxPrepared {
				offboard_vtxo_ids: ids.clone(),
				offboard_tx: tx.clone(),
				forfeit_cosign_nonces: vec![],
				movement_id: MovementId(1),
			},
			Progress::ReadyForBroadcast {
				offboard_vtxo_ids: ids.clone(),
				signed_offboard_tx: tx.clone(),
				movement_id: MovementId(1),
			},
			Progress::AwaitingConfirmations {
				offboard_vtxo_ids: ids,
				offboard_txid: tx.compute_txid(),
				offboard_tx: tx,
				movement_id: MovementId(1),
				created_at: chrono::Utc::now(),
			},
			Progress::Abandoned {
				ending: Ending::Failed,
				reason: "test".to_owned(),
				split_offboard_vtxo_ids: vec![],
			},
		]
	}

	/// The kind of offboard that reaches `progress`.
	fn kind_for(progress: &Progress, inputs: &[&Vtxo<Full>]) -> OffboardKind {
		match progress {
			Progress::PrepareSplit |
			Progress::SplitWithArkoor |
			Progress::SplitRequested |
			Progress::SplitCosigned { .. } |
			Progress::ArkoorRegistrationRequired { .. } => send_onchain(inputs),
			_ => offboard_whole(inputs),
		}
	}

	fn the_only_movement(history: &[Movement]) -> &Movement {
		assert_eq!(history.len(), 1, "expected exactly one movement: {:?}", history);
		&history[0]
	}

	#[test]
	fn cancel_refusal_keeps_what_may_be_the_servers() {
		let (a, _) = faucet_coins();
		let refused = every_phase(&[&a]).iter()
			.map(|p| (p.name(), p.cancel_refusal().is_some()))
			.collect::<Vec<_>>();
		assert_eq!(refused, [
			("start", false),
			// Nothing has been sent to the server yet.
			("prepare-split", false),
			// An older bark sent the split from this phase.
			("split-with-arkoor", true),
			// The server may hold the inputs spent.
			("split-requested", true),
			// The vtxos the split made are not stored yet.
			("split-cosigned", true),
			("arkoor-registration-required", false),
			("ready-for-offboard", false),
			// Back from a lost finish session: the finish may have gone through.
			("ready-for-offboard", true),
			("offboard-tx-prepared", true),
			("ready-for-broadcast", true),
			("awaiting-confirmations", true),
			// A cancel only completes its cleanup.
			("abandoned", false),
		]);
	}

	/// A checkpoint an older bark wrote in its split phase still reads, as the
	/// phase this bark treats as possibly with the server, and a new offboard's
	/// phase before its split is written under a name of its own.
	#[test]
	fn an_older_barks_split_phase_still_reads() {
		let read = serde_json::from_str::<Progress>("\"SplitWithArkoor\"").unwrap();
		assert_eq!(read, Progress::SplitWithArkoor);
		assert!(read.cancel_refusal().is_some());
		assert_eq!(serde_json::to_string(&Progress::PrepareSplit).unwrap(), "\"PrepareSplit\"");
	}

	#[test]
	fn a_vtxo_expiring_at_the_tip_counts_as_expired() {
		let wallet_vtxo = |v: Vtxo<Full>| WalletVtxo {
			vtxo: v.into_bare(),
			state: VtxoState::Spendable,
			exit_depth: 0,
			exit_tx_weight: bitcoin::Weight::ZERO,
			registered: false,
		};
		let before = vtxo(1_000, TIP - 1);
		let at = vtxo(2_000, TIP);
		let after = vtxo(3_000, TIP + 1);
		let expired = expired_vtxo_ids(&[
			wallet_vtxo(before.clone()), wallet_vtxo(at.clone()), wallet_vtxo(after),
		], TIP);
		assert_eq!(expired, [before.id(), at.id()]);
	}

	/// The testnet faucet's case: a send-onchain whose inputs were picked
	/// while one of them was expired. The server refuses to split it, so the
	/// offboard must end on the first pass, give back both inputs, and not
	/// run again: one that this bark started, before it asks the server, and
	/// the faucet's own, written by an older bark that left no trace of a
	/// split in the wallet.
	#[tokio::test]
	async fn expired_send_onchain_ends_once_and_releases_its_inputs() {
		for progress in [Progress::PrepareSplit, Progress::SplitWithArkoor] {
			expired_send_onchain_ends_once_in(progress).await;
		}
	}

	async fn expired_send_onchain_ends_once_in(progress: Progress) {
		let wallet = wallet().await;
		let (expired, fresh) = faucet_coins();
		store_locked(&wallet, &[&expired, &fresh], ID).await;
		// Held by another action, which this one must not touch.
		let other = vtxo(50_000, TIP + 500);
		store_locked(&wallet, &[&other], "another-action").await;
		persist(&wallet, &offboard(send_onchain(&[&expired, &fresh]), progress)).await;

		wallet.sync_pending_offboards().await.unwrap();

		assert!(wallet.pending_offboards().await.unwrap().is_empty());
		assert_eq!(state(&wallet, &fresh).await, VtxoState::Spendable);
		// The expired one goes back too, so a refresh can take it.
		assert_eq!(state(&wallet, &expired).await, VtxoState::Spendable);
		assert_eq!(state(&wallet, &other).await, held_by("another-action"));
		let history = wallet.history().await.unwrap();
		let movement = the_only_movement(&history);
		assert_eq!(movement.status, MovementStatus::Failed);
		assert_eq!(movement.effective_balance, SignedAmount::ZERO);
		assert_eq!(movement.subsystem.name, Subsystem::OFFBOARD.as_name());

		// Later passes find nothing to retry and change nothing.
		wallet.sync_pending_offboards().await.unwrap();
		wallet.sync_pending_offboards().await.unwrap();
		assert!(wallet.pending_offboards().await.unwrap().is_empty());
		assert_eq!(wallet.history().await.unwrap(), history);
		assert_eq!(state(&wallet, &fresh).await, VtxoState::Spendable);
		assert_eq!(state(&wallet, &other).await, held_by("another-action"));
	}

	/// An offboard of whole vtxos tries the server first, since the server
	/// may take expired vtxos in an offboard; once that step fails with an
	/// input expired it ends instead of retrying.
	#[tokio::test]
	async fn expired_offboard_ends_once_its_prepare_fails() {
		let wallet = wallet().await;
		let (expired, fresh) = faucet_coins();
		store_locked(&wallet, &[&expired, &fresh], ID).await;
		let inputs = [&expired, &fresh];
		persist(&wallet, &offboard(offboard_whole(&inputs), ready(&inputs))).await;

		wallet.sync_pending_offboards().await.unwrap();

		assert!(wallet.pending_offboards().await.unwrap().is_empty());
		assert_eq!(state(&wallet, &fresh).await, VtxoState::Spendable);
		assert_eq!(state(&wallet, &expired).await, VtxoState::Spendable);
		let history = wallet.history().await.unwrap();
		assert_eq!(the_only_movement(&history).status, MovementStatus::Failed);

		wallet.sync_pending_offboards().await.unwrap();
		assert_eq!(wallet.history().await.unwrap(), history);
	}

	/// With nothing expired, a failing step is retried as before: the
	/// offboard stays where it was, holding its inputs, with no movement
	/// ended.
	#[tokio::test]
	async fn unexpired_offboard_carries_on() {
		let fresh = [vtxo(233_339, TIP + 1), vtxo(19_532, TIP + 500)];
		let inputs = [&fresh[0], &fresh[1]];
		for (action, retried) in [
			// Its split may now have reached the server, so it is retried from
			// there.
			(
				offboard(send_onchain(&inputs), Progress::PrepareSplit),
				offboard(send_onchain(&inputs), Progress::SplitRequested),
			),
			(
				offboard(send_onchain(&inputs), Progress::SplitWithArkoor),
				offboard(send_onchain(&inputs), Progress::SplitRequested),
			),
			(
				offboard(offboard_whole(&inputs), ready(&inputs)),
				offboard(offboard_whole(&inputs), ready(&inputs)),
			),
		] {
			let wallet = wallet().await;
			store_locked(&wallet, &inputs, ID).await;
			persist(&wallet, &action).await;

			for _ in 0..2 {
				wallet.sync_pending_offboards().await.unwrap();
				assert_eq!(wallet.pending_offboards().await.unwrap(), [retried.clone()]);
				for v in inputs {
					assert_eq!(state(&wallet, v).await, held_by(ID));
				}
				assert!(wallet.history().await.unwrap().iter()
					.all(|m| m.status == MovementStatus::Pending));
			}
		}
	}

	/// Once its forfeit signatures may have reached the server, an offboard
	/// keeps its inputs locked even when they have expired: they may belong
	/// to the server.
	#[tokio::test]
	async fn expired_inputs_of_a_committed_offboard_stay_locked() {
		let (expired, fresh) = faucet_coins();
		let inputs = [&expired, &fresh];
		let tx = dummy_tx();
		for progress in [
			Progress::ReadyForOffboard {
				offboard_vtxo_ids: ids(&inputs), prior_txid: Some(tx.compute_txid()),
			},
			Progress::OffboardTxPrepared {
				offboard_vtxo_ids: ids(&inputs),
				offboard_tx: tx.clone(),
				forfeit_cosign_nonces: vec![],
				movement_id: MovementId(1),
			},
		] {
			let wallet = wallet().await;
			store_locked(&wallet, &inputs, ID).await;
			let action = offboard(offboard_whole(&inputs), progress);
			persist(&wallet, &action).await;

			wallet.sync_pending_offboards().await.unwrap();

			assert_eq!(wallet.pending_offboards().await.unwrap(), [action.clone()]);
			assert_eq!(state(&wallet, &expired).await, held_by(ID));
			assert_eq!(state(&wallet, &fresh).await, held_by(ID));
			assert!(wallet.history().await.unwrap().is_empty());
		}
	}

	/// A server refusal to register the vtxos a split made ends the offboard
	/// once they have expired, and parks it as before while they have not.
	#[tokio::test]
	async fn rejected_registration_ends_only_with_expired_split_vtxos() {
		let rejection = || AdvanceError::Server(tonic::Status::invalid_argument("refused"));
		let (expired, fresh) = faucet_coins();
		let inputs = [vtxo(300_000, TIP + 500)];

		let wallet = wallet().await;
		store_locked(&wallet, &[&expired, &fresh], ID).await;
		let action = offboard(send_onchain(&[&inputs[0]]), Progress::ArkoorRegistrationRequired {
			offboard_vtxo_ids: vec![expired.id()],
			change_vtxo_ids: vec![fresh.id()],
		});
		match action.on_rejection(&wallet, rejection()).await.unwrap() {
			Advance::Next(abandoned) => {
				match &abandoned.progress {
					Progress::Abandoned { ending, split_offboard_vtxo_ids, .. } => {
						assert_eq!(*ending, Ending::Failed);
						assert_eq!(*split_offboard_vtxo_ids, [expired.id()]);
					},
					other => panic!("expected the offboard abandoned, found {:?}", other),
				}
				persist(&wallet, &abandoned).await;
			},
			_ => panic!("an expired split vtxo must end the offboard"),
		}
		wallet.sync_pending_offboards().await.unwrap();
		assert!(checkpoint(&wallet).await.is_none());
		assert_eq!(state(&wallet, &expired).await, VtxoState::Spendable);
		assert_eq!(state(&wallet, &fresh).await, VtxoState::Spendable);
		let history = wallet.history().await.unwrap();
		let movement = the_only_movement(&history);
		assert_eq!(movement.status, MovementStatus::Failed);
		// The vtxo the split made comes back with the change.
		assert!(movement.output_vtxos.contains(&expired.id()));

		let wallet = super::test::wallet().await;
		let unexpired = vtxo(200_000, TIP + 500);
		store_locked(&wallet, &[&unexpired, &fresh], ID).await;
		let action = offboard(send_onchain(&[&inputs[0]]), Progress::ArkoorRegistrationRequired {
			offboard_vtxo_ids: vec![unexpired.id()],
			change_vtxo_ids: vec![fresh.id()],
		});
		match action.clone().on_rejection(&wallet, rejection()).await.unwrap() {
			Advance::Park { state, .. } => assert_eq!(state, action),
			_ => panic!("unexpired split vtxos must keep the offboard parked"),
		}
		assert!(wallet.history().await.unwrap().is_empty());
	}

	#[tokio::test]
	async fn operator_cancels_a_stuck_offboard() {
		let fresh = [vtxo(233_339, TIP + 1), vtxo(19_532, TIP + 500)];
		let inputs = [&fresh[0], &fresh[1]];
		for action in [
			offboard(send_onchain(&inputs), Progress::PrepareSplit),
			offboard(offboard_whole(&inputs), ready(&inputs)),
		] {
			let wallet = wallet().await;
			store_locked(&wallet, &inputs, ID).await;
			let other = vtxo(50_000, TIP + 500);
			store_locked(&wallet, &[&other], "another-action").await;
			persist(&wallet, &action).await;

			let outcome = wallet.cancel_wallet_action(&ID.to_owned()).await.unwrap();
			assert_eq!(outcome, CancelOutcome::Canceled);

			assert!(wallet.pending_wallet_actions().await.unwrap().is_empty());
			for v in inputs {
				assert_eq!(state(&wallet, v).await, VtxoState::Spendable);
			}
			assert_eq!(state(&wallet, &other).await, held_by("another-action"));
			let history = wallet.history().await.unwrap();
			let movement = the_only_movement(&history);
			assert_eq!(movement.status, MovementStatus::Canceled);
			assert_eq!(movement.effective_balance, SignedAmount::ZERO);

			// Nothing is left to cancel, nor to retry.
			let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
			assert!(err.to_string().contains("no pending offboard"), "{:#}", err);
			wallet.sync_pending_offboards().await.unwrap();
			assert_eq!(wallet.history().await.unwrap(), history);
		}
	}

	#[tokio::test]
	async fn operator_cancel_refuses_a_committed_offboard() {
		let (expired, fresh) = faucet_coins();
		let inputs = [&expired, &fresh];
		for progress in every_phase(&inputs) {
			if progress.cancel_refusal().is_none() {
				continue;
			}
			let wallet = wallet().await;
			store_locked(&wallet, &inputs, ID).await;
			let action = offboard(kind_for(&progress, &inputs), progress);
			persist(&wallet, &action).await;

			let err = wallet.cancel_wallet_action(&ID.to_owned()).await.unwrap_err();
			assert!(err.to_string().contains("cannot be cancelled"), "{:#}", err);

			assert_eq!(wallet.pending_offboards().await.unwrap(), [action.clone()]);
			for v in inputs {
				assert_eq!(state(&wallet, v).await, held_by(ID));
			}
			assert!(wallet.history().await.unwrap().is_empty());
		}
	}

	#[tokio::test]
	async fn operator_cancel_waits_for_a_running_drive() {
		let wallet = wallet().await;
		let (_, fresh) = faucet_coins();
		store_locked(&wallet, &[&fresh], ID).await;
		let action = offboard(offboard_whole(&[&fresh]), ready(&[&fresh]));
		persist(&wallet, &action).await;

		let drive = wallet.inner.lock_manager.try_lock(ID).await.unwrap();
		let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
		assert!(err.to_string().contains("being worked on"), "{:#}", err);
		assert_eq!(wallet.pending_offboards().await.unwrap(), [action]);
		assert_eq!(state(&wallet, &fresh).await, held_by(ID));
		drop(drive);

		wallet.cancel_offboard(&ID.to_owned()).await.unwrap();
		assert_eq!(state(&wallet, &fresh).await, VtxoState::Spendable);
	}

	/// Once the split may have reached the server, which then holds the
	/// inputs spent, neither a cancel nor their expiry gives them back: the
	/// offboard keeps retrying the split until the server answers.
	#[tokio::test]
	async fn a_split_that_may_have_reached_the_server_keeps_its_inputs() {
		let (expired, fresh) = faucet_coins();
		let inputs = [&expired, &fresh];
		let wallet = wallet().await;
		store_locked(&wallet, &inputs, ID).await;
		let action = offboard(send_onchain(&inputs), Progress::SplitRequested);
		persist(&wallet, &action).await;

		let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
		assert!(err.to_string().contains("cannot be cancelled"), "{:#}", err);

		// The split fails without a server, as a lost answer would.
		for _ in 0..2 {
			wallet.sync_pending_offboards().await.unwrap();
			assert_eq!(checkpoint(&wallet).await, Some(action.clone()));
			for v in inputs {
				assert_eq!(state(&wallet, v).await, held_by(ID));
			}
			assert!(wallet.history().await.unwrap().is_empty());
		}
	}

	/// A refusal of the split, with an input expired, ends the offboard and
	/// gives the inputs back: the server refuses to split an expired input,
	/// and any split of it it did cosign made vtxos expiring with it.
	#[tokio::test]
	async fn a_refused_split_of_an_expired_input_ends_the_offboard() {
		let (expired, fresh) = faucet_coins();
		let inputs = [&expired, &fresh];
		let wallet = wallet().await;
		store_locked(&wallet, &inputs, ID).await;
		let action = offboard(send_onchain(&inputs), Progress::SplitRequested);
		persist(&wallet, &action).await;

		let refusal = AdvanceError::Server(tonic::Status::invalid_argument("expired input"));
		match action.on_rejection(&wallet, refusal).await.unwrap() {
			Advance::Next(abandoned) => {
				assert!(matches!(abandoned.progress,
					Progress::Abandoned { ending: Ending::Failed, .. }));
				persist(&wallet, &abandoned).await;
			},
			_ => panic!("a refused split must end the offboard"),
		}
		wallet.sync_pending_offboards().await.unwrap();

		assert!(checkpoint(&wallet).await.is_none());
		for v in inputs {
			assert_eq!(state(&wallet, v).await, VtxoState::Spendable);
		}
		let history = wallet.history().await.unwrap();
		assert_eq!(the_only_movement(&history).status, MovementStatus::Failed);
	}

	/// A refusal of the split while no input has expired proves nothing: the
	/// request refused may repeat one the server cosigned, whose answer was
	/// lost. The offboard waits where it is, its inputs locked, to ask again.
	#[tokio::test]
	async fn an_ambiguous_split_refusal_keeps_the_inputs_locked() {
		let fresh = [vtxo(233_339, TIP + 1), vtxo(19_532, TIP + 500)];
		let inputs = [&fresh[0], &fresh[1]];
		let wallet = wallet().await;
		store_locked(&wallet, &inputs, ID).await;
		let action = offboard(send_onchain(&inputs), Progress::SplitRequested);
		persist(&wallet, &action).await;

		for refusal in [
			tonic::Status::invalid_argument("input already spent"),
			tonic::Status::not_found("unknown input"),
		] {
			match action.clone().on_rejection(&wallet, AdvanceError::Server(refusal)).await.unwrap() {
				Advance::Park { state, wake_after, error } => {
					assert_eq!(state, action);
					assert!(wake_after.is_some(), "the split is to be requested again");
					assert!(error.is_some(), "the refusal is reported");
				},
				_ => panic!("an ambiguous refusal must keep the split where it is"),
			}
			for v in inputs {
				assert_eq!(state(&wallet, v).await, held_by(ID));
			}
			assert!(wallet.history().await.unwrap().is_empty());
			let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
			assert!(err.to_string().contains("cannot be cancelled"), "{:#}", err);
		}
	}

	/// The kinds of trace a split leaves in the wallet once the server has
	/// cosigned it, as an older bark's split step left them when cut short:
	/// an input already marked spent, or a vtxo the split made, held by the
	/// offboard.
	#[derive(Debug, Clone, Copy)]
	enum SplitTrace {
		InputSpent,
		SplitVtxoHeld,
	}

	/// An offboard of the faucet's coins, written by an older bark from the
	/// phase it split them in, with `trace` of that split in `wallet`.
	async fn legacy_split_with(wallet: &Wallet, trace: SplitTrace) -> (Offboard, Vec<Vtxo<Full>>) {
		let (expired, fresh) = faucet_coins();
		store_locked(wallet, &[&expired, &fresh], ID).await;
		match trace {
			SplitTrace::InputSpent => {
				wallet.mark_vtxos_as_spent(&[fresh.id()]).await.unwrap();
			},
			SplitTrace::SplitVtxoHeld => {
				store_locked(wallet, &[&vtxo(201_000, TIP + 500)], ID).await;
			},
		}
		let action = offboard(send_onchain(&[&expired, &fresh]), Progress::SplitWithArkoor);
		persist(wallet, &action).await;
		(action, vec![expired, fresh])
	}

	/// An older bark's split that left a trace in the wallet was cosigned by
	/// the server, so its inputs are never given back: not by a cancel, not
	/// for their expiry, and not on a refusal of the split asked again.
	#[tokio::test]
	async fn a_legacy_split_that_left_a_trace_keeps_its_inputs() {
		for trace in [SplitTrace::InputSpent, SplitTrace::SplitVtxoHeld] {
			let wallet = wallet().await;
			let (action, inputs) = legacy_split_with(&wallet, trace).await;
			let held = wallet.get_vtxos_locked_by_action(&ID.to_owned()).await.unwrap();
			let before = states(&wallet, &inputs).await;

			let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
			assert!(err.to_string().contains("cannot be cancelled"), "{:?}: {:#}", trace, err);
			assert!(action.fail_if_expired(&wallet).await.unwrap().is_none(), "{:?}", trace);

			// Driven, it asks the server again, from where nothing gives the
			// inputs back; without a server that fails, as a lost answer would.
			wallet.sync_pending_offboards().await.unwrap();
			let requested = offboard(action.kind.clone(), Progress::SplitRequested);
			assert_eq!(checkpoint(&wallet).await, Some(requested.clone()), "{:?}", trace);

			// Its refusal doesn't give them back either, expired as one is.
			let refusal = AdvanceError::Server(tonic::Status::invalid_argument("expired input"));
			match requested.clone().on_rejection(&wallet, refusal).await.unwrap() {
				Advance::Park { state, .. } => assert_eq!(state, requested, "{:?}", trace),
				_ => panic!("{:?}: a split with a trace must keep its inputs", trace),
			}

			assert_eq!(states(&wallet, &inputs).await, before, "{:?}", trace);
			assert_eq!(
				wallet.get_vtxos_locked_by_action(&ID.to_owned()).await.unwrap(), held,
				"{:?}", trace,
			);
			assert!(wallet.history().await.unwrap().is_empty(), "{:?}", trace);
		}
	}

	async fn states(wallet: &Wallet, vtxos: &[Vtxo<Full>]) -> Vec<VtxoState> {
		let mut states = Vec::with_capacity(vtxos.len());
		for v in vtxos {
			states.push(state(wallet, v).await);
		}
		states
	}

	/// A split the server cosigned is stored from the checkpoint, without the
	/// server: its inputs are spent whatever their expiry, and the vtxos it
	/// made are the offboard's.
	#[tokio::test]
	async fn a_cosigned_split_is_stored_not_given_back() {
		let (expired, fresh) = faucet_coins();
		let inputs = [&expired, &fresh];
		let made = vtxo(201_000, TIP + 600);
		let change = vtxo(51_000, TIP + 600);
		let wallet = wallet().await;
		store_locked(&wallet, &inputs, ID).await;
		let action = offboard(send_onchain(&inputs), Progress::SplitCosigned {
			offboard_vtxos: vec![made.clone()],
			change_vtxos: vec![change.clone()],
		});
		persist(&wallet, &action).await;

		let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
		assert!(err.to_string().contains("cannot be cancelled"), "{:#}", err);
		assert!(wallet.history().await.unwrap().is_empty());

		// Its registration then fails without a server, and it waits there.
		wallet.sync_pending_offboards().await.unwrap();

		assert_eq!(checkpoint(&wallet).await, Some(offboard(send_onchain(&inputs),
			Progress::ArkoorRegistrationRequired {
				offboard_vtxo_ids: vec![made.id()],
				change_vtxo_ids: vec![change.id()],
			},
		)));
		for v in inputs {
			assert_eq!(state(&wallet, v).await, VtxoState::Spent);
		}
		assert_eq!(state(&wallet, &made).await, held_by(ID));
		assert_eq!(state(&wallet, &change).await, held_by(ID));
		let history = wallet.history().await.unwrap();
		assert_eq!(the_only_movement(&history).status, MovementStatus::Pending);
	}

	/// A cosigned split stored again, as a replayed step does, keeps what has
	/// become of its vtxos since: the change released after its registration
	/// stays spendable, and both stay registered.
	#[tokio::test]
	async fn a_replayed_cosigned_split_keeps_what_its_vtxos_became() {
		let fresh = [vtxo(233_339, TIP + 1), vtxo(19_532, TIP + 500)];
		let inputs = [&fresh[0], &fresh[1]];
		let made = vtxo(201_000, TIP + 600);
		let change = vtxo(51_000, TIP + 600);
		let wallet = wallet().await;
		store_locked(&wallet, &inputs, ID).await;
		let cosigned = offboard(send_onchain(&inputs), Progress::SplitCosigned {
			offboard_vtxos: vec![made.clone()],
			change_vtxos: vec![change.clone()],
		});

		let Advance::Next(recorded) = cosigned.clone().advance(&wallet).await.unwrap() else {
			panic!("a cosigned split is stored without the server");
		};
		// As its registration leaves them.
		wallet.inner.db.mark_vtxos_registered(&[made.id(), change.id()]).await.unwrap();
		wallet.unlock_vtxos(
			&[change.id()], Some(VtxoLockHolder::Action { id: ID.to_owned() }),
		).await.unwrap();
		let history = wallet.history().await.unwrap();

		let Advance::Next(replayed) = cosigned.advance(&wallet).await.unwrap() else {
			panic!("a cosigned split is stored again without the server");
		};

		assert_eq!(replayed, recorded);
		assert_eq!(state(&wallet, &change).await, VtxoState::Spendable);
		assert_eq!(state(&wallet, &made).await, held_by(ID));
		for v in [&made, &change] {
			let stored = wallet.inner.db.get_wallet_vtxo(v.id()).await.unwrap().unwrap();
			assert!(stored.registered, "{} lost its registration", v.id());
		}
		for v in inputs {
			assert_eq!(state(&wallet, v).await, VtxoState::Spent);
		}
		assert_eq!(wallet.history().await.unwrap(), history);
		assert_eq!(the_only_movement(&history).status, MovementStatus::Pending);
	}

	/// A drive handed an offboard read before another drive moved it past the
	/// forfeit line drives it from where it now is: its expired inputs stay
	/// locked, and the newer checkpoint stays.
	#[tokio::test]
	async fn a_stale_snapshot_does_not_undo_a_drive_past_the_forfeit_line() {
		let (expired, fresh) = faucet_coins();
		let inputs = [&expired, &fresh];
		let wallet = wallet().await;
		store_locked(&wallet, &inputs, ID).await;
		let stale = offboard(offboard_whole(&inputs), ready(&inputs));
		let now = offboard(offboard_whole(&inputs), Progress::OffboardTxPrepared {
			offboard_vtxo_ids: ids(&inputs),
			offboard_tx: dummy_tx(),
			forfeit_cosign_nonces: vec![],
			movement_id: MovementId(1),
		});
		persist(&wallet, &now).await;

		// Its finish fails without a server; driven from the stale phase, its
		// prepare would have failed instead and released the expired inputs.
		wallet.drive_action(stale, DriveMode::UntilParkOrDone).await.unwrap_err();

		assert_eq!(checkpoint(&wallet).await, Some(now));
		for v in inputs {
			assert_eq!(state(&wallet, v).await, held_by(ID));
		}
		assert!(wallet.history().await.unwrap().is_empty());
	}

	/// A drive handed an offboard read before it was cancelled leaves it
	/// cancelled: the checkpoint is not written back and the movement stays
	/// canceled.
	#[tokio::test]
	async fn a_stale_snapshot_does_not_resurrect_a_cancelled_offboard() {
		let fresh = [vtxo(233_339, TIP + 1), vtxo(19_532, TIP + 500)];
		let inputs = [&fresh[0], &fresh[1]];
		let wallet = wallet().await;
		store_locked(&wallet, &inputs, ID).await;
		let stale = offboard(offboard_whole(&inputs), ready(&inputs));
		persist(&wallet, &stale).await;
		wallet.cancel_offboard(&ID.to_owned()).await.unwrap();
		let history = wallet.history().await.unwrap();

		// Driven from the stale phase, its prepare would fail without a
		// server and park it, writing its checkpoint back.
		wallet.drive_action(stale, DriveMode::UntilParkOrDone).await.unwrap();

		assert!(wallet.pending_wallet_actions().await.unwrap().is_empty());
		for v in inputs {
			assert_eq!(state(&wallet, v).await, VtxoState::Spendable);
		}
		assert_eq!(wallet.history().await.unwrap(), history);
		assert_eq!(the_only_movement(&history).status, MovementStatus::Canceled);
	}

	/// A cancel cut short leaves the offboard abandoned, never back where it
	/// was: a later sync or cancel only completes the cleanup, however many
	/// times it is cut short in turn.
	#[tokio::test]
	async fn an_interrupted_cancel_is_completed_and_never_resumed() {
		let fresh = [vtxo(233_339, TIP + 1), vtxo(19_532, TIP + 500)];
		let inputs = [&fresh[0], &fresh[1]];
		for complete_by_cancel in [false, true] {
			let (wallet, faults) = faulty_wallet().await;
			store_locked(&wallet, &inputs, ID).await;
			let other = vtxo(50_000, TIP + 500);
			store_locked(&wallet, &[&other], "another-action").await;
			let action = offboard(offboard_whole(&inputs), ready(&inputs));
			persist(&wallet, &action).await;

			// Cut short before any vtxo is released.
			fail_writes(&faults, &[partition::VTXO]);
			let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
			assert!(format!("{:#}", err).contains("injected write failure"), "{:#}", err);
			assert_abandoned(&wallet, Ending::Canceled).await;
			for v in inputs {
				assert_eq!(state(&wallet, v).await, held_by(ID));
			}
			let history = wallet.history().await.unwrap();
			assert_eq!(the_only_movement(&history).status, MovementStatus::Canceled);
			// It is listed with what it still holds, though its step is gone.
			let [pending] = wallet.pending_wallet_actions().await.unwrap().try_into().unwrap();
			assert!(pending.as_offboard().unwrap().step_vtxo_ids().is_empty());
			let mut listed = wallet.wallet_action_vtxo_ids(&pending).await.unwrap();
			listed.sort();
			let mut held = ids(&inputs);
			held.sort();
			assert_eq!(listed, held);

			// Cut short again before the checkpoint is removed: the drive
			// reports it.
			fail_writes(&faults, &[partition::WALLET_ACTION_CHECKPOINT]);
			let err = wallet.drive_action(action.clone(), DriveMode::UntilParkOrDone).await
				.unwrap_err();
			assert!(format!("{:#}", err).contains("removing its checkpoint failed"), "{:#}", err);
			assert_abandoned(&wallet, Ending::Canceled).await;
			for v in inputs {
				assert_eq!(state(&wallet, v).await, VtxoState::Spendable);
			}
			assert_eq!(wallet.history().await.unwrap(), history);
			// Nothing held is left to list.
			let [pending] = wallet.pending_wallet_actions().await.unwrap().try_into().unwrap();
			assert!(wallet.wallet_action_vtxo_ids(&pending).await.unwrap().is_empty());

			fail_writes(&faults, &[]);
			if complete_by_cancel {
				let outcome = wallet.cancel_offboard(&ID.to_owned()).await.unwrap();
				assert_eq!(outcome, CancelOutcome::CleanupCompleted { ending: Ending::Canceled });
			} else {
				wallet.sync_pending_offboards().await.unwrap();
			}
			assert!(wallet.pending_wallet_actions().await.unwrap().is_empty());
			for v in inputs {
				assert_eq!(state(&wallet, v).await, VtxoState::Spendable);
			}
			assert_eq!(state(&wallet, &other).await, held_by("another-action"));
			assert_eq!(wallet.history().await.unwrap(), history);
		}
	}

	/// The faucet's offboard, ending by itself, cut short the same way: it
	/// stays abandoned as failed, and a later cancel completes it without
	/// turning it into a canceled one.
	#[tokio::test]
	async fn an_interrupted_failure_is_completed_and_never_resumed() {
		let (wallet, faults) = faulty_wallet().await;
		let (expired, fresh) = faucet_coins();
		let inputs = [&expired, &fresh];
		store_locked(&wallet, &inputs, ID).await;
		persist(&wallet, &offboard(send_onchain(&inputs), Progress::SplitWithArkoor)).await;

		fail_writes(&faults, &[partition::VTXO]);
		for _ in 0..2 {
			wallet.sync_pending_offboards().await.unwrap();
			assert_abandoned(&wallet, Ending::Failed).await;
			for v in inputs {
				assert_eq!(state(&wallet, v).await, held_by(ID));
			}
		}
		let history = wallet.history().await.unwrap();
		assert_eq!(the_only_movement(&history).status, MovementStatus::Failed);

		fail_writes(&faults, &[]);
		let outcome = wallet.cancel_wallet_action(&ID.to_owned()).await.unwrap();
		assert_eq!(outcome, CancelOutcome::CleanupCompleted { ending: Ending::Failed });
		assert!(checkpoint(&wallet).await.is_none());
		for v in inputs {
			assert_eq!(state(&wallet, v).await, VtxoState::Spendable);
		}
		assert_eq!(wallet.history().await.unwrap(), history);
	}

	/// Ending an action takes its lock, which names it: the guard keeps any
	/// other holder out, and a drive or cancel can't run under another
	/// action's guard.
	#[tokio::test]
	async fn an_action_ends_only_under_its_own_lock() {
		let wallet = wallet().await;
		let (_, fresh) = faucet_coins();
		store_locked(&wallet, &[&fresh], ID).await;
		let action = offboard(offboard_whole(&[&fresh]), ready(&[&fresh]));
		persist(&wallet, &action).await;

		let other = wallet.try_lock_action(&"another-action".to_owned()).await.unwrap();
		let err = wallet.drive_action_with_guard(action.clone(), DriveMode::UntilParkOrDone, other)
			.await.unwrap_err();
		assert!(err.to_string().contains("under the lock of action"), "{:#}", err);
		let other = wallet.try_lock_action(&"another-action".to_owned()).await.unwrap();
		let err = super::cancel_offboard(&wallet, &action, &other).await.unwrap_err();
		assert!(err.to_string().contains("under the lock of action"), "{:#}", err);
		drop(other);
		assert_eq!(checkpoint(&wallet).await, Some(action));
		assert_eq!(state(&wallet, &fresh).await, held_by(ID));

		let guard = wallet.try_lock_action(&ID.to_owned()).await.unwrap();
		assert_eq!(guard.id(), ID);
		assert!(wallet.try_lock_action(&ID.to_owned()).await.is_none());
		let err = wallet.cancel_offboard(&ID.to_owned()).await.unwrap_err();
		assert!(err.to_string().contains("being worked on"), "{:#}", err);
		wallet.stop_wallet_action(&guard).await.unwrap();
		assert!(checkpoint(&wallet).await.is_none());
		assert_eq!(state(&wallet, &fresh).await, VtxoState::Spendable);
		drop(guard);
		assert!(wallet.try_lock_action(&ID.to_owned()).await.is_some());
	}

	/// An offboard that can't lock its inputs never started: it ends without
	/// a movement and leaves alone the lock that stood in its way.
	#[tokio::test]
	async fn an_offboard_that_cannot_lock_its_inputs_ends_without_a_movement() {
		let wallet = wallet().await;
		let (_, fresh) = faucet_coins();
		store_locked(&wallet, &[&fresh], "another-action").await;
		persist(&wallet, &offboard(offboard_whole(&[&fresh]), Progress::Start)).await;

		wallet.sync_pending_offboards().await.unwrap();

		assert!(checkpoint(&wallet).await.is_none());
		assert_eq!(state(&wallet, &fresh).await, held_by("another-action"));
		assert!(wallet.history().await.unwrap().is_empty());
	}
}
