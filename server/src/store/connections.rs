//! The server's connection pool: how large it is, how long a task waits for
//! a connection, and the check every connection passes before it is handed
//! out.
//!
//! A connection can come back to the pool with a statement still running on
//! it: when the task that ran it is dropped mid-statement (an HTTP client
//! that gives up and closes its connection drops the handler), PostgreSQL
//! goes on running the statement, and anything the next holder sends waits
//! behind it. bb8's own check would wait there too, for the whole of a
//! task's wait, and then hand the connection back, still busy, to the next
//! task, so one abandoned statement of a minute fails every task that draws
//! that connection for a minute. Here the check has a short limit of its own
//! ([`CHECK_WITHIN`]): a connection that does not answer within it is set
//! aside, out of the pool, until PostgreSQL answers on it, and then closed;
//! the task takes another connection or a new one.
//!
//! Nothing here ever cancels the statement left running. What waits on such
//! a connection may be a COMMIT: an operator that keeps every commit off the
//! machine (a synchronous standby, or WAL archiving through a synchronous
//! receiver) has each COMMIT wait until the standby holds it, and a cancel
//! sent to a backend in that wait ends the wait, not the transaction.
//! PostgreSQL then answers "canceling wait for synchronous replication due
//! to user request; the transaction has already committed locally, but
//! might not have been replicated to the standby", and the server would go
//! on from a commit its backup never got. So the statement is left to end
//! by itself: a COMMIT when the standby has it, anything else at the
//! statement limit ([`PoolSettings::statement_timeout`]), which ends a
//! runaway statement and never a commit's wait for the standby.
//!
//! A connection set aside still counts toward the pool's size: the pool and
//! what is set aside never hold more than [`PoolSettings::size`] connections
//! together, so a standby that stalls while clients give up cannot use up
//! PostgreSQL's connections, which other databases of the cluster share.
//! With every connection set aside, a task waits out its wait and is
//! refused `busy`, until a statement ends.
//!
//! The wallets' mailbox reads draw from connections of their own
//! ([`Lanes`], [`PoolSettings::mailbox_reads`]), kept and counted the same
//! way, beside the pool's. A read is one indexed statement, answered in
//! milliseconds; in the pool it waited behind every round, transfer and task
//! holding a connection, and bb8 hands a connection coming free to whichever
//! task asks first, not to the one waiting longest, so under load a read
//! could wait out the whole of its wait and be answered `busy` (arca#690).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bb8_postgres::PostgresConnectionManager;
use tokio_postgres::NoTls;

/// How the pool is sized and how long a task waits ([`crate::store::Store::connect_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolSettings {
	/// The most connections the pool keeps open.
	pub size: u32,
	/// How long a task waits for a connection before it is refused one
	/// ([`crate::store::StoreError::Busy`]).
	pub wait: Duration,
	/// The longest a statement may run before PostgreSQL cancels it
	/// (`statement_timeout`); zero for no limit. Migrations, the start-up
	/// rewrite after a restore, and the check of a pass's log of open items
	/// against the whole history ([`crate::store::Store::recount_open`]) run
	/// without one. A COMMIT waiting for a
	/// synchronous standby is not a statement running: the limit never ends
	/// that wait.
	pub statement_timeout: Duration,
	/// The connections kept for the wallets' mailbox reads (`mailbox_read`,
	/// `mailbox_reads`), beside the pool's `size`, which nothing else draws
	/// from: a read waits for no connection a round, a transfer or a task
	/// holds, and a burst of reads takes none from them. Each read
	/// takes one connection for its one statement and the acknowledgements of
	/// the heads it serves. 0 reads mailboxes from the pool.
	pub mailbox_reads: u32,
}

impl PoolSettings {
	/// Thirty-two connections, a wait of ten seconds and statements of at
	/// most thirty seconds, and four connections more for mailbox reads.
	/// Thirty-two covers the server's own tasks (each holds one connection
	/// at a time) beside a burst of wallets' requests; a mailbox read holds
	/// its connection for a millisecond or two, so four answer far more reads
	/// than the reads' rate lets in. Together they stay well within
	/// PostgreSQL's default of a hundred connections with a second server on
	/// the same database host (72 for the two). The slowest statements the
	/// server runs on a store of some 50,000 batch leaves take a few seconds
	/// (the in-flight reads a round makes); thirty seconds leaves them room
	/// tenfold, and ends a statement gone wrong before it holds a connection
	/// for minutes.
	pub const DEFAULT: PoolSettings = PoolSettings {
		size: 32,
		wait: Duration::from_secs(10),
		statement_timeout: Duration::from_secs(30),
		mailbox_reads: 4,
	};
}

/// Which of the store's connections a task draws from ([`Lanes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
	/// The pool every task and request shares.
	Shared,
	/// The connections kept for mailbox reads.
	Mailbox,
}

/// The store's connections: the pool every task and request shares, and the
/// connections kept for mailbox reads, which nothing else draws from (`None`
/// when [`PoolSettings::mailbox_reads`] is 0, the reads drawing from the
/// pool).
pub(crate) struct Lanes<M: bb8::ManageConnection> {
	pub(crate) shared: bb8::Pool<M>,
	pub(crate) mailbox: Option<bb8::Pool<M>>,
}

impl<M: bb8::ManageConnection> Clone for Lanes<M> {
	fn clone(&self) -> Lanes<M> {
		Lanes { shared: self.shared.clone(), mailbox: self.mailbox.clone() }
	}
}

impl<M: bb8::ManageConnection> Lanes<M> {
	/// The lanes of `settings`, each lane's connections made by
	/// `manager(lane, size)`: none opened before a task asks for one, each
	/// checked before it is handed out, and a task waiting for one at most
	/// [`PoolSettings::wait`].
	pub(crate) async fn build(settings: &PoolSettings, mut manager: impl FnMut(Lane, u32) -> M,
		sink: impl Fn() -> Box<dyn bb8::ErrorSink<M::Error>>) -> Result<Lanes<M>, M::Error>
	{
		let lane = |manager: M, size: u32| {
			bb8::Pool::builder()
				.max_size(size)
				.connection_timeout(if settings.wait.is_zero() { Duration::from_millis(1) } else { settings.wait })
				.error_sink(sink())
				.build(manager)
		};
		let size = settings.size.max(1);
		let shared = lane(manager(Lane::Shared, size), size).await?;
		let mailbox = match settings.mailbox_reads {
			0 => None,
			n => Some(lane(manager(Lane::Mailbox, n), n).await?),
		};
		Ok(Lanes { shared, mailbox })
	}

	/// What a mailbox read draws from: its own connections, or the pool
	/// when it keeps none.
	pub(crate) fn mailbox(&self) -> &bb8::Pool<M> {
		self.mailbox.as_ref().unwrap_or(&self.shared)
	}
}

impl Default for PoolSettings {
	fn default() -> PoolSettings {
		PoolSettings::DEFAULT
	}
}

/// How long a connection has to answer the check before it is handed out:
/// an empty statement, which a connection with nothing running answers in a
/// round trip.
pub const CHECK_WITHIN: Duration = Duration::from_secs(1);

/// Why a connection could not be made or failed its check.
#[derive(Debug, thiserror::Error)]
pub enum ConnError {
	#[error(transparent)]
	Db(#[from] tokio_postgres::Error),
	#[error("a connection did not answer its check within {0:?}, a statement abandoned on it still running: \
		it is set aside until the statement ends, and closed then")]
	Stuck(Duration),
	#[error("every connection the pool may hold is in use or set aside with a statement still running on it ({0} set aside): \
		none is opened until one ends")]
	Full(u64),
}

/// What the pool has been through since the server started, beside what
/// bb8 counts itself ([`crate::store::Store::pool_status`]).
#[derive(Debug, Default)]
pub(crate) struct Counters {
	/// Connections taken out of the pool because they did not answer their
	/// check in time.
	pub stuck: AtomicU64,
	/// Of those, the ones still waiting for PostgreSQL to answer.
	pub set_aside: AtomicU64,
	/// Coins whose rows were read ahead of a walk ([`crate::store::Store::coins_read_ahead`]).
	pub read_ahead: AtomicU64,
	/// Connections open: the pool's and the ones set aside.
	open: AtomicU64,
}

/// One of the connections the pool may hold ([`PoolSettings::size`]), from
/// before it is opened until it is closed.
struct Slot(Arc<Counters>);

impl Slot {
	fn take(counters: &Arc<Counters>, size: u32) -> Option<Slot> {
		if counters.open.fetch_add(1, Ordering::SeqCst) >= u64::from(size) {
			counters.open.fetch_sub(1, Ordering::SeqCst);
			return None;
		}
		Some(Slot(counters.clone()))
	}
}

impl Drop for Slot {
	fn drop(&mut self) {
		self.0.open.fetch_sub(1, Ordering::SeqCst);
	}
}

/// A connection of the pool. It reads as the client it holds.
pub struct Pooled(Option<(tokio_postgres::Client, Slot)>);

impl std::ops::Deref for Pooled {
	type Target = tokio_postgres::Client;

	fn deref(&self) -> &tokio_postgres::Client {
		// Emptied only by a failed check, after which bb8 drops it unused.
		&self.0.as_ref().expect("a connection handed out holds its client").0
	}
}

impl std::ops::DerefMut for Pooled {
	fn deref_mut(&mut self) -> &mut tokio_postgres::Client {
		&mut self.0.as_mut().expect("a connection handed out holds its client").0
	}
}

/// bb8's manager for PostgreSQL with a time limit on the check
/// ([`CHECK_WITHIN`]) and a bound on the connections open, set aside ones
/// included.
pub(crate) struct Manager {
	inner: PostgresConnectionManager<NoTls>,
	check_within: Duration,
	size: u32,
	counters: Arc<Counters>,
}

impl Manager {
	pub(crate) fn new(config: tokio_postgres::Config, check_within: Duration, size: u32, counters: Arc<Counters>) -> Manager {
		Manager { inner: PostgresConnectionManager::new(config, NoTls), check_within, size, counters }
	}
}

impl bb8::ManageConnection for Manager {
	type Connection = Pooled;
	type Error = ConnError;

	async fn connect(&self) -> Result<Pooled, ConnError> {
		let Some(slot) = Slot::take(&self.counters, self.size) else {
			return Err(ConnError::Full(self.counters.set_aside.load(Ordering::SeqCst)));
		};
		let client = bb8::ManageConnection::connect(&self.inner).await?;
		Ok(Pooled(Some((client, slot))))
	}

	async fn is_valid(&self, conn: &mut Pooled) -> Result<(), ConnError> {
		let Some((client, _)) = conn.0.as_ref() else { return Err(ConnError::Stuck(self.check_within)) };
		match tokio::time::timeout(self.check_within, client.simple_query("")).await {
			Ok(r) => r.map(|_| ()).map_err(ConnError::from),
			Err(_) => {
				// Never cancelled (see the module's note): taken out of the
				// pool, and closed once PostgreSQL answers on it, when the
				// statement left on it has ended, or the connection breaks.
				// Until then it keeps its slot of the pool's size.
				let (client, slot) = conn.0.take().expect("checked above");
				self.counters.stuck.fetch_add(1, Ordering::SeqCst);
				self.counters.set_aside.fetch_add(1, Ordering::SeqCst);
				let counters = self.counters.clone();
				tokio::spawn(async move {
					let since = std::time::Instant::now();
					let _ = client.simple_query("").await;
					counters.set_aside.fetch_sub(1, Ordering::SeqCst);
					log::info!("database: a connection set aside is closed, the statement left on it over after {:?}", since.elapsed());
					drop((client, slot));
				});
				Err(ConnError::Stuck(self.check_within))
			},
		}
	}

	fn has_broken(&self, conn: &mut Pooled) -> bool {
		conn.0.as_ref().is_some_and(|(client, _)| client.is_closed())
	}
}

/// Logs what bb8 reports of connections it could not make or closed. A pool
/// held full by connections set aside is not logged here, once for every
/// task that waits: the tasks' own refusals say it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LogSink;

impl bb8::ErrorSink<ConnError> for LogSink {
	fn sink(&self, error: ConnError) {
		match error {
			ConnError::Full(_) => log::debug!("database: {}", error),
			_ => log::warn!("database: {}", error),
		}
	}

	fn boxed_clone(&self) -> Box<dyn bb8::ErrorSink<ConnError>> {
		Box::new(*self)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	use std::time::Instant;

	/// Connections that cost nothing to make: what the lanes do with them
	/// is what is tested, not PostgreSQL.
	struct Free;

	impl bb8::ManageConnection for Free {
		type Connection = ();
		type Error = std::convert::Infallible;

		async fn connect(&self) -> Result<(), Self::Error> {
			Ok(())
		}

		async fn is_valid(&self, _: &mut ()) -> Result<(), Self::Error> {
			Ok(())
		}

		fn has_broken(&self, _: &mut ()) -> bool {
			false
		}
	}

	#[derive(Debug, Clone, Copy)]
	struct Silent;

	impl bb8::ErrorSink<std::convert::Infallible> for Silent {
		fn sink(&self, _: std::convert::Infallible) {}

		fn boxed_clone(&self) -> Box<dyn bb8::ErrorSink<std::convert::Infallible>> {
			Box::new(*self)
		}
	}

	async fn lanes(settings: PoolSettings) -> (Lanes<Free>, Vec<(Lane, u32)>) {
		let mut made = vec![];
		let l = Lanes::build(&settings, |lane, size| {
			made.push((lane, size));
			Free
		}, || Box::new(Silent)).await.unwrap();
		(l, made)
	}

	/// What the server does to the pool under load, as on the public testnet
	/// in arca#690: rounds, transfers and tasks hold every connection, and
	/// each takes the next one again the moment it hands its last back. On
	/// one thread, as on a busy runtime, the task that hands a connection
	/// back runs on and takes it before the read woken for it can: the read
	/// waits out the whole wait and is refused, however short each holder's
	/// turn. Returns how long the read took, and whether it got a
	/// connection.
	async fn read_under_load(settings: PoolSettings) -> (Duration, bool) {
		let (l, _) = lanes(settings).await;
		let busy = Arc::new(std::sync::atomic::AtomicBool::new(true));
		let mut holders = vec![];
		for _ in 0..settings.size {
			let (pool, busy) = (l.shared.clone(), busy.clone());
			let held = pool.get_owned().await.expect("a connection for each holder");
			holders.push(tokio::spawn(async move {
				let mut held = Some(held);
				while busy.load(Ordering::SeqCst) {
					tokio::time::sleep(Duration::from_millis(2)).await;
					drop(held.take());
					held = Some(pool.get_owned().await.expect("the holder's next connection"));
				}
			}));
		}
		tokio::task::yield_now().await;
		let start = Instant::now();
		let got = l.mailbox().get().await.is_ok();
		let took = start.elapsed();
		busy.store(false, Ordering::SeqCst);
		for h in holders {
			h.await.unwrap();
		}
		(took, got)
	}

	/// Under that load a read from the pool is refused at the end of its
	/// wait, as every mailbox read was before it had connections of its
	/// own; with them it is answered at once. The holders never touch the
	/// mailbox lane, so nothing the pool's tasks do reaches it.
	#[tokio::test(flavor = "current_thread")]
	async fn a_mailbox_read_waits_for_no_task_of_the_pool() {
		let wait = Duration::from_millis(400);
		let shared = PoolSettings { size: 4, wait, statement_timeout: Duration::ZERO, mailbox_reads: 0 };
		let (took, got) = read_under_load(shared).await;
		println!("a mailbox read from the pool under load: {:?}, answered {}", took, got);
		assert!(!got, "the pool, every connection held and taken again, refuses the read");
		assert!(took >= wait, "the read waited out the whole wait: {:?}", took);

		let own = PoolSettings { mailbox_reads: 2, ..shared };
		let (took, got) = read_under_load(own).await;
		println!("a mailbox read from its own lane under the same load: {:?}", took);
		assert!(got, "the lane answers the read");
		assert!(took < wait, "answered before the shared-pool wait ceiling: {:?}", took);
	}

	/// Each lane is its own pool of its own size; a lane of none reads from
	/// the pool. No connection is opened before a task asks for one.
	#[tokio::test]
	async fn the_lanes_are_sized_as_set() {
		let wait = Duration::from_millis(100);
		let (l, made) = lanes(PoolSettings { size: 6, mailbox_reads: 3, wait, ..PoolSettings::DEFAULT }).await;
		assert_eq!(made, vec![(Lane::Shared, 6), (Lane::Mailbox, 3)]);
		assert_eq!(l.shared.state().connections, 0, "opened as asked for");
		let mailbox = l.mailbox.as_ref().expect("a lane of three");
		let mut held = vec![];
		for _ in 0..3 {
			held.push(l.mailbox().get().await.expect("one of the lane's three"));
		}
		assert_eq!((mailbox.state().connections, l.shared.state().connections), (3, 0), "the reads took the lane's, none of the pool's");
		assert!(l.mailbox().get().await.is_err(), "the lane holds three, and the fourth read waits out its wait");
		assert!(l.shared.get().await.is_ok(), "while the pool's are free for its tasks");
		drop(held);

		let (l, made) = lanes(PoolSettings { size: 0, mailbox_reads: 0, ..PoolSettings::DEFAULT }).await;
		assert_eq!(made, vec![(Lane::Shared, 1)], "a pool of at least one, and no lane");
		assert!(l.mailbox.is_none());
		let c = l.mailbox().get().await.unwrap();
		assert_eq!(l.shared.state().connections, 1, "the read took the pool's");
		drop(c);
	}

	/// The default keeps four connections for mailbox reads, and with the
	/// pool's thirty-two two servers on one database host hold well under
	/// PostgreSQL's default of a hundred.
	#[test]
	fn the_default_keeps_connections_for_mailbox_reads() {
		let d = PoolSettings::default();
		assert_eq!((d.size, d.mailbox_reads), (32, 4));
		assert!(2 * (d.size + d.mailbox_reads) <= 80);
	}
}
