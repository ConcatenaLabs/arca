//! Wallet action infrastructure.
//!
//! A *wallet action* is a multi-step operation that moves vtxos (e.g. a
//! lightning send). Each step is small, persists its outcome to a
//! checkpoint, and is safe to re-drive after a crash.
//!
//! This module defines the generic vocabulary; per-kind machinery (state
//! machines, transition functions) lives in submodules.

pub mod arkoor_send;
pub mod board;
pub mod lightning;
pub mod offboard;

use std::time::Duration;

use anyhow::Context;
use log::{debug, trace, warn};
use server_rpc::StatusExt;

use ark::VtxoId;

use crate::{Wallet, WalletVtxo};
use crate::actions::arkoor_send::ArkoorSend;
use crate::actions::board::Board;
use crate::actions::lightning::pay::LightningSend;
use crate::actions::lightning::receive::LightningReceive;
use crate::actions::offboard::{Ending, Offboard};
use crate::lock_manager::LockGuard;
use crate::vtxo::{VtxoState, VtxoStateKind, VtxoValidationError};

pub(crate) const BASE_RETRY_BACKOFF: Duration = Duration::from_secs(1);

/// Tagged union of every kind of checkpoint the wallet persists.
///
/// Used as the serialization boundary for the
/// `bark_wallet_action_checkpoint` table; per-kind logic lives on each
/// variant's payload type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletActionCheckpoint {
	LightningSend(LightningSend),
	LightningReceive(LightningReceive),
	ArkoorSend(ArkoorSend),
	Board(Board),
	Offboard(Offboard),
}

impl WalletActionCheckpoint {
	pub fn id(&self) -> WalletActionId {
		match self {
			WalletActionCheckpoint::LightningSend(s) => s.id(),
			WalletActionCheckpoint::LightningReceive(r) => r.id(),
			WalletActionCheckpoint::ArkoorSend(s) => s.id(),
			WalletActionCheckpoint::Board(s) => s.id(),
			WalletActionCheckpoint::Offboard(o) => o.id(),
		}
	}

	/// A short name for the kind of action, as shown to an operator.
	pub fn kind_name(&self) -> &'static str {
		match self {
			WalletActionCheckpoint::LightningSend(_) => "lightning-send",
			WalletActionCheckpoint::LightningReceive(_) => "lightning-receive",
			WalletActionCheckpoint::ArkoorSend(_) => "arkoor-send",
			WalletActionCheckpoint::Board(_) => "board",
			WalletActionCheckpoint::Offboard(_) => "offboard",
		}
	}

	/// Why [Wallet::cancel_wallet_action] would refuse to cancel this action
	/// now, or `None` when it would cancel it.
	pub fn cancel_refusal(&self) -> Option<&'static str> {
		match self {
			WalletActionCheckpoint::Offboard(o) => o.progress.cancel_refusal(),
			WalletActionCheckpoint::LightningSend(_) |
			WalletActionCheckpoint::LightningReceive(_) |
			WalletActionCheckpoint::ArkoorSend(_) |
			WalletActionCheckpoint::Board(_) => Some("only offboards can be cancelled by hand"),
		}
	}

	pub fn as_lightning_send(&self) -> Option<&LightningSend> {
		match self {
			WalletActionCheckpoint::LightningSend(s) => Some(s),
			_ => None,
		}
	}

	pub fn into_lightning_send(self) -> Option<LightningSend> {
		match self {
			WalletActionCheckpoint::LightningSend(s) => Some(s),
			_ => None,
		}
	}

	pub fn as_lightning_receive(&self) -> Option<&LightningReceive> {
		match self {
			WalletActionCheckpoint::LightningReceive(r) => Some(r),
			_ => None,
		}
	}

	pub fn into_lightning_receive(self) -> Option<LightningReceive> {
		match self {
			WalletActionCheckpoint::LightningReceive(r) => Some(r),
			_ => None,
		}
	}

	pub fn as_arkoor_send(&self) -> Option<&ArkoorSend> {
		match self {
			WalletActionCheckpoint::ArkoorSend(s) => Some(s),
			_ => None,
		}
	}

	pub fn into_arkoor_send(self) -> Option<ArkoorSend> {
		match self {
			WalletActionCheckpoint::ArkoorSend(s) => Some(s),
			_ => None,
		}
	}

	pub fn as_board(&self) -> Option<&Board> {
		match self {
			WalletActionCheckpoint::Board(s) => Some(s),
			_ => None,
		}
	}

	pub fn into_board(self) -> Option<Board> {
		match self {
			WalletActionCheckpoint::Board(s) => Some(s),
			_ => None,
		}
	}

	pub fn as_offboard(&self) -> Option<&Offboard> {
		match self {
			WalletActionCheckpoint::Offboard(o) => Some(o),
			_ => None,
		}
	}

	pub fn into_offboard(self) -> Option<Offboard> {
		match self {
			WalletActionCheckpoint::Offboard(o) => Some(o),
			_ => None,
		}
	}
}

impl From<LightningSend> for WalletActionCheckpoint {
	fn from(s: LightningSend) -> Self {
		WalletActionCheckpoint::LightningSend(s)
	}
}

impl From<LightningReceive> for WalletActionCheckpoint {
	fn from(r: LightningReceive) -> Self {
		WalletActionCheckpoint::LightningReceive(r)
	}
}

impl From<ArkoorSend> for WalletActionCheckpoint {
	fn from(s: ArkoorSend) -> Self {
		WalletActionCheckpoint::ArkoorSend(s)
	}
}

impl From<Board> for WalletActionCheckpoint {
	fn from(s: Board) -> Self {
		WalletActionCheckpoint::Board(s)
	}
}

impl From<Offboard> for WalletActionCheckpoint {
	fn from(o: Offboard) -> Self {
		WalletActionCheckpoint::Offboard(o)
	}
}

/// `TryFrom<WalletActionCheckpoint>` for each kind's payload, handing the
/// checkpoint back when it holds another kind.
macro_rules! impl_try_from_checkpoint {
	($($kind:ident),*) => {$(
		impl TryFrom<WalletActionCheckpoint> for $kind {
			type Error = WalletActionCheckpoint;

			fn try_from(checkpoint: WalletActionCheckpoint) -> Result<Self, Self::Error> {
				match checkpoint {
					WalletActionCheckpoint::$kind(action) => Ok(action),
					other => Err(other),
				}
			}
		}
	)*};
}

impl_try_from_checkpoint!(LightningSend, LightningReceive, ArkoorSend, Board, Offboard);

/// Stable identifier for a wallet action.
///
/// The id must be derivable from the action's identity (e.g. the payment
/// hash for a lightning send) so that restarting the same action picks
/// up the same checkpoint row.
pub type WalletActionId = String;

/// The per-action lock of one wallet action, held until this is dropped.
///
/// Only [Wallet::try_lock_action] makes one, so holding one proves that no
/// drive, cancel or cleanup of that action runs alongside. What changes an
/// action's checkpoint or its vtxo locks outside its own steps takes one.
#[derive(Debug)]
pub(crate) struct ActionLockGuard {
	id: WalletActionId,
	_guard: Box<dyn LockGuard>,
}

impl ActionLockGuard {
	/// The id of the action whose lock this is.
	pub(crate) fn id(&self) -> &WalletActionId {
		&self.id
	}
}

/// What [Wallet::cancel_wallet_action] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
	/// The action was still under way and is now canceled: its movement is
	/// recorded as canceled and every vtxo it held is spendable again.
	Canceled,
	/// The action had already ended, as `ending` says, and only its cleanup was
	/// left, which is now complete: every vtxo it held is spendable again, and
	/// its movement keeps how it ended.
	CleanupCompleted {
		ending: Ending,
	},
}

/// Outcome of one `WalletAction::advance` call.
///
/// The executor uses these to decide whether to persist, loop, schedule
/// a wake-up or remove the checkpoint.
pub enum Advance<A> {
	/// Transition to a new state. Executor persists `state` and calls
	/// `advance` on it.
	Next(A),
	/// Pause until something external (notification, periodic sync) or
	/// `wake_after` (when set) re-drives the action. Executor persists
	/// `state` and returns.
	///
	/// `wake_after` is a hint, not a guarantee: it lives only in this
	/// process and is lost across restarts. `advance` MUST tolerate
	/// being called before the hint has elapsed.
	///
	/// `error` is the error that caused the park, if any.
	Park {
		state: A,
		wake_after: Option<Duration>,
		error: Option<AdvanceError>,
	},
	/// Terminal: executor removes the checkpoint row. Any permanent fact
	/// the action wants to retain (e.g. an "invoice paid" record) must
	/// be written to its own table before returning `Done`.
	Done,
	/// Terminal: executor removes the checkpoint row because of a fatal error.
	/// This advance should only be returned when no server change occured yet
	/// or when process has checked server status is expected one and it is
	/// safe to remove checkpoint
	Failed(anyhow::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum AdvanceError {
	#[error("An error occurred while communicating with the server: {0}")]
	Server(tonic::Status),
	#[error("An error occurred while validating a VTXO: {0}")]
	Vtxo(VtxoValidationError),
	#[error("An error occurred while processing the action: {0}")]
	Other(#[from] anyhow::Error),
}

impl AdvanceError {
	pub fn is_server_rejection(&self) -> bool {
		match self {
			AdvanceError::Server(err) => err.is_rejection(),
			_ => false,
		}
	}
}

/// Park action with backoff
///
/// Pass the error when the caller should hear why it parked.
pub fn park_with_backoff<A: WalletAction>(
	state: A,
	attempts: u32,
	error: Option<AdvanceError>,
) -> Advance<A> {
	let delay = attempts.pow(2) * BASE_RETRY_BACKOFF;
	debug!("action {} retrying; sleeping {:?} before re-drive", state.id(), delay);
	Advance::Park { state, wake_after: Some(delay), error }
}

/// Whether to double-drive each action step to check reentrancy, set via the
/// `BARK_DOUBLE_DRIVE_ACTIONS` env var. Empty, `0` and `false` count as unset.
/// Debug-only, compiled out of release.
/// See `just int-bark-sdk-action-reentrancy`.
#[cfg(debug_assertions)]
fn double_drive_actions() -> bool {
	match std::env::var("BARK_DOUBLE_DRIVE_ACTIONS") {
		Ok(v) => !matches!(v.trim(), "" | "0" | "false"),
		Err(_) => false,
	}
}

/// Assert advancing the same state twice produced an equivalent outcome (same
/// [`Advance`] kind, same checkpoint for non-terminal kinds); a divergence is a
/// non-idempotency bug and panics, naming the offending step. Two errors count
/// as equivalent: [`AdvanceError`] isn't comparable.
#[cfg(debug_assertions)]
fn assert_reentrant<A>(
	first: &Result<Advance<A>, AdvanceError>,
	second: &Result<Advance<A>, AdvanceError>,
) where
	A: Into<WalletActionCheckpoint> + Clone,
{
	fn describe<A: Into<WalletActionCheckpoint> + Clone>(
		result: &Result<Advance<A>, AdvanceError>,
	) -> (&'static str, Option<WalletActionCheckpoint>) {
		match result {
			Ok(Advance::Next(state)) => ("Next", Some(state.clone().into())),
			Ok(Advance::Park { state, .. }) => ("Park", Some(state.clone().into())),
			Ok(Advance::Done) => ("Done", None),
			Ok(Advance::Failed(_)) => ("Failed", None),
			Err(_) => ("Err", None),
		}
	}

	assert_eq!(
		describe(first), describe(second),
		"wallet action is not reentrant: advancing the same state twice diverged",
	);
}

/// A wallet action that can be driven step-by-step.
///
/// Implementors define the per-kind state machine; the executor owns the
/// loop, persistence, retry tracking and wake scheduling.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait WalletAction: Sized + Send + Sync {
	/// Get an identifier for this action
	///
	/// The `id` returned MUST be stable across calls on the same logical
	/// action (different states of the same action share an id).
	fn id(&self) -> WalletActionId;

	/// Called to advance the action state
	///
	/// MUST be re-entrant: it may be called more than once for the same logical
	/// step (after a crash, after an early wake, after a notification arrives).
	/// All side effects it triggers must therefore be idempotent.
	async fn advance(self, wallet: &Wallet) -> Result<Advance<Self>, AdvanceError>;

	/// Called when the action should be retried
	///
	/// `error` is the failure that triggered the retry; implementations can
	/// attach it to their park so callers driving [DriveMode::UntilParkOrDone]
	/// see why the action stopped.
	async fn on_retry(
		self,
		_wallet: &Wallet,
		attempts: u32,
		_error: AdvanceError,
	) -> anyhow::Result<Advance<Self>> {
		Ok(park_with_backoff(self, attempts, None))
	}

	/// Called when the server rejected one of our requests
	///
	/// MUST be re-entrant for the same reason as [WalletAction::advance]:
	/// it may run partially, crash, and be re-driven against the state the action
	/// subsequently lands in.
	async fn on_rejection(self, _wallet: &Wallet, _error: AdvanceError)
		-> anyhow::Result<Advance<Self>>;
}

/// How aggressively the executor should drive an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveMode {
	/// Drive until the action parks or completes, then return.
	UntilParkOrDone,
	/// Drive past parks, sleeping between iterations, until the action
	/// returns [`Advance::Done`].
	UntilDone,
}

impl Wallet {
	/// List the VTXOs currently locked by a specific wallet action.
	///
	/// Used by the executor to free reservations when an action fails
	/// terminally without having transitioned its vtxos through the
	/// normal Spent/Spendable channels.
	async fn get_vtxos_locked_by_action(
		&self,
		action_id: &WalletActionId,
	) -> anyhow::Result<Vec<WalletVtxo>> {
		let all = self.inner.db.get_vtxos_by_state(&[VtxoStateKind::Locked]).await?;
		Ok(all.into_iter().filter(|v| match &v.state {
			VtxoState::Locked { holder: Some(crate::vtxo::VtxoLockHolder::Action { id }) } => {
				id == action_id
			},
			_ => false,
		}).collect())
	}

	/// Release every vtxo currently locked by the given action,
	/// returning each one to [`crate::vtxo::VtxoState::Spendable`].
	///
	/// Cheap when nothing is held (no-op). Used as the cleanup hook by
	/// the executor on `Advance::Done` and `Advance::Failed`, through
	/// [`Self::stop_wallet_action`], and by an abandoned offboard's cleanup.
	///
	/// Only for an action that no longer needs what it holds, from inside its
	/// own drive or under its lock ([ActionLockGuard]): released while it runs,
	/// the vtxos could be spent twice.
	pub(crate) async fn release_action_locks(
		&self,
		action_id: &WalletActionId,
	) -> anyhow::Result<()> {
		let vtxos = self.get_vtxos_locked_by_action(action_id).await?;
		if vtxos.is_empty() {
			return Ok(());
		}
		debug!("releasing {} vtxo lock(s) held by action {}", vtxos.len(), action_id);
		self.unlock_vtxos(
			vtxos, Some(crate::vtxo::VtxoLockHolder::Action { id: action_id.clone() }),
		).await
	}

	/// Take the per-action lock of action `id`, or `None` when something
	/// else holds it (a drive, a cancel or a cleanup of that action).
	pub(crate) async fn try_lock_action(&self, id: &WalletActionId) -> Option<ActionLockGuard> {
		let guard = self.inner.lock_manager.try_lock(id).await?;
		Some(ActionLockGuard { id: id.clone(), _guard: guard })
	}

	/// End the wallet action whose lock `guard` holds: release its vtxo locks
	/// and remove its checkpoint row.
	///
	/// For an action that has ended, as the executor finds on `Advance::Done`
	/// or `Advance::Failed`, or that its own cancel has proved safe to drop:
	/// whatever the action still holds becomes spendable. The guard keeps any
	/// drive of the action from running alongside. An owner cancels an action
	/// with [Wallet::cancel_wallet_action], never with this.
	pub(crate) async fn stop_wallet_action(&self, guard: &ActionLockGuard) -> anyhow::Result<()> {
		self.release_action_locks(guard.id()).await?;
		self.inner.db.remove_wallet_action_checkpoint(guard.id()).await?;
		Ok(())
	}

	/// Every wallet action still pending, i.e. that still has a checkpoint.
	pub async fn pending_wallet_actions(&self) -> anyhow::Result<Vec<WalletActionCheckpoint>> {
		self.inner.db.get_all_wallet_action_checkpoints().await
	}

	/// The vtxos a pending wallet action names, as an operator is shown them.
	///
	/// For an offboard, those its current step spends or holds
	/// ([Offboard::step_vtxo_ids]); once it is abandoned, those it still holds
	/// locked until its cleanup completes. Empty for the other kinds.
	pub async fn wallet_action_vtxo_ids(
		&self,
		action: &WalletActionCheckpoint,
	) -> anyhow::Result<Vec<VtxoId>> {
		match action {
			WalletActionCheckpoint::Offboard(o) if o.progress.is_abandoned() => {
				let held = self.get_vtxos_locked_by_action(&o.id).await?;
				Ok(held.iter().map(|v| v.id()).collect())
			},
			WalletActionCheckpoint::Offboard(o) => Ok(o.step_vtxo_ids()),
			WalletActionCheckpoint::LightningSend(_) |
			WalletActionCheckpoint::LightningReceive(_) |
			WalletActionCheckpoint::ArkoorSend(_) |
			WalletActionCheckpoint::Board(_) => Ok(Vec::new()),
		}
	}

	/// Cancel a pending wallet action that will not complete, by its id.
	///
	/// Only offboards can be cancelled this way ([Wallet::cancel_offboard],
	/// which refuses one whose vtxos may already be forfeited). The other
	/// kinds end by themselves or have a cancel of their own: a lightning
	/// receive is cancelled with [Wallet::cancel_lightning_receive], a
	/// lightning send ends once its HTLCs near expiry, and an arkoor send or
	/// a board may already have moved funds that dropping it would not give
	/// back.
	///
	/// An offboard that had already ended, and whose cleanup was cut short, is
	/// not canceled again: its cleanup is completed, and the outcome tells.
	pub async fn cancel_wallet_action(&self, id: &WalletActionId) -> anyhow::Result<CancelOutcome> {
		let checkpoint = self.inner.db.get_wallet_action_checkpoint(id).await?
			.with_context(|| format!("no pending wallet action with id {}", id))?;
		match checkpoint {
			WalletActionCheckpoint::Offboard(_) => self.cancel_offboard(id).await,
			other => bail!("{} action {} can't be cancelled: {}",
				other.kind_name(), id, other.cancel_refusal().unwrap_or("not supported"),
			),
		}
	}

	/// Drive a wallet action to its next park or terminal state.
	///
	/// Holds a per-action-id in-flight guard so concurrent drives of
	/// the same action (e.g. the periodic sync racing a user call)
	/// don't step on each other.
	///
	/// `action` only names the action to drive. It was read before the guard
	/// was taken, so another drive may have moved the action on since, or a
	/// cancel ended it: what is driven is its checkpoint as the database holds
	/// it once the guard is held. An action whose checkpoint is gone has ended
	/// and is left alone.
	pub async fn drive_action<A>(&self, action: A, mode: DriveMode) -> anyhow::Result<()>
	where
		A: WalletAction + Into<WalletActionCheckpoint> + Clone
			+ TryFrom<WalletActionCheckpoint, Error = WalletActionCheckpoint>,
	{
		let id = action.id();
		let guard = match self.try_lock_action(&id).await {
			Some(g) => g,
			None => {
				trace!("action {} is already being driven, skipping", id);
				return Ok(());
			},
		};

		let checkpoint = match self.inner.db.get_wallet_action_checkpoint(&id).await? {
			Some(checkpoint) => checkpoint,
			None => {
				trace!("action {} has ended since it was read, skipping", id);
				return Ok(());
			},
		};
		let action = A::try_from(checkpoint).map_err(|other| anyhow!(
			"checkpoint {} now holds a {} action", id, other.kind_name(),
		))?;

		self.drive_action_with_guard(action, mode, guard).await
	}

	/// Drive an action assuming the caller already holds its per-id
	/// lock. `lock_guard` MUST be the guard [Wallet::try_lock_action]
	/// returned for `action.id()`; it is held for RAII and dropped when this
	/// function returns.
	///
	/// `action` MUST be what the action's checkpoint holds, read or written
	/// while the guard was held: an older copy would be driven from a state
	/// the action has left (see [Wallet::drive_action]).
	pub(crate) async fn drive_action_with_guard<A>(
		&self,
		action: A,
		mode: DriveMode,
		lock_guard: ActionLockGuard,
	) -> anyhow::Result<()>
	where
		A: WalletAction + Into<WalletActionCheckpoint> + Clone,
	{
		ensure!(*lock_guard.id() == action.id(),
			"action {} driven under the lock of action {}", action.id(), lock_guard.id(),
		);
		// Box the driver so its state machine lives on the heap rather
		// than inline in the caller's future.
		Box::pin(self.run_action_loop(action, mode, &lock_guard)).await
	}

	/// Run one `advance` step.
	///
	/// In debug builds with `BARK_DOUBLE_DRIVE_ACTIONS` set (see
	/// [`double_drive_actions`]) the step runs twice from the same state and
	/// [`assert_reentrant`] checks both reach an equivalent checkpoint,
	/// exercising `advance`'s idempotency contract. Keep the second run; its
	/// side effects are the ones the persisted state references.
	async fn advance_step<A>(&self, action: A) -> Result<Advance<A>, AdvanceError>
	where
		A: WalletAction + Into<WalletActionCheckpoint> + Clone,
	{
		#[cfg(debug_assertions)]
		if double_drive_actions() {
			let snapshot = action.clone();
			let first = action.advance(self).await;
			let second = snapshot.advance(self).await;

			// A first run that parks made no committed progress: it is a
			// "nothing finished, re-drive me later" outcome (waiting on a
			// confirmation, polling for an incoming payment, retrying a
			// transient server rejection). The second run is that later
			// re-drive and may legitimately diverge once the awaited condition
			// clears, progressing to the next step or completing. So only
			// assert equivalence when the first run committed a step (Next),
			// finished (Done) or failed terminally.
			let first_parked = matches!(first, Ok(Advance::Park { .. }));
			if !first_parked {
				assert_reentrant(&first, &second);
			}
			return second;
		}

		action.advance(self).await
	}

	async fn run_action_loop<A>(
		&self,
		mut action: A,
		mode: DriveMode,
		lock_guard: &ActionLockGuard,
	) -> anyhow::Result<()>
	where
		A: WalletAction + Into<WalletActionCheckpoint> + Clone,
	{
		// In-memory counter for transient errors. Lives only for this
		// drive_action call so the backoff curve resets between drives.
		let mut retries: u32 = 0;

		loop {
			let id = action.id();
			// Snapshot for the error path: advance consumes self, and
			// on_rejection also takes self by value, so we need a
			// copy around if budget exhausts.
			let snapshot = action.clone();

			let advance = match self.advance_step(action).await {
				Ok(advance) => { advance },
				Err(e) if e.is_server_rejection() => {
					warn!("action {} got rejected by server: {:#}", id, e);
					snapshot.on_rejection(self, e).await.inspect_err(|err| {
						warn!("action {} on_rejection failed, leaving checkpoint for retry: {:#}", id, err);
					})?
				}
				Err(e) => {
					retries = retries.saturating_add(1);
					log::error!("Got error {:?} from action {}, retrying", e, id);
					snapshot.on_retry(self, retries, e).await.inspect_err(|err| {
						warn!("action {} on_retry failed, leaving checkpoint for retry: {:#}", id, err);
					})?
				},
			};

			match advance {
				Advance::Next(next) => {
					retries = 0;
					let checkpoint: WalletActionCheckpoint = next.clone().into();
					self.inner.db.upsert_wallet_action_checkpoint(&id, &checkpoint).await?;
					action = next;
				},
				Advance::Park { state, wake_after, error } => {
					let checkpoint: WalletActionCheckpoint = state.clone().into();
					self.inner.db.upsert_wallet_action_checkpoint(&id, &checkpoint).await?;
					match mode {
						DriveMode::UntilParkOrDone => {
							return match error {
								Some(error) => Err(error.into()),
								None => Ok(()),
							};
						},
						DriveMode::UntilDone => {
							if let Some(delay) = wake_after {
								debug!("action {} parked; sleeping {:?} before re-drive", id, delay);
								bark_runtime::sleep(delay).await;
								action = state;
							} else {
								return match error {
									Some(error) => Err(error.into()),
									None => Ok(()),
								};
							}
						},
					}
				},
				Advance::Done => {
					// The action did what it set out to do, so a cleanup that
					// fails is only logged: a caller told it failed might repeat
					// a payment that went through. The checkpoint it leaves is
					// driven again, which `advance` must allow, until it is gone.
					if let Err(e) = self.stop_wallet_action(lock_guard).await {
						warn!("action {} done but couldn't clean up: {:#}", id, e);
					}
					return Ok(());
				},
				Advance::Failed(e) => {
					// The caller must hear that the action may still hold vtxos
					// or a checkpoint.
					if let Err(cleanup) = self.stop_wallet_action(lock_guard).await {
						return Err(anyhow!(
							"action {} failed, then releasing its vtxos and removing its \
							checkpoint failed: {:#}; it failed with: {:#}",
							id, cleanup, e,
						));
					}
					return Err(e);
				},
			}
		}
	}
}
