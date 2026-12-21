//! An in-memory [StorageAdaptor] whose writes can be made to fail, for tests
//! that cut a multi-write operation short where a crash or a full disk would.

use std::sync::{Arc, Mutex};

use crate::persist::adaptor::{Query, QueryRange, Record, StorageAdaptor};
use crate::persist::adaptor::memory::MemoryStorageAdaptor;

/// The partitions whose writes fail in a [FaultyStore], shared with the test
/// that switches them.
pub(crate) type Faults = Arc<Mutex<Vec<u8>>>;

/// An in-memory store whose writes to the partitions listed in its [Faults]
/// fail, leaving the record as it was.
pub(crate) struct FaultyStore {
	inner: MemoryStorageAdaptor,
	failing: Faults,
}

impl FaultyStore {
	/// An empty store, and the switch for its faults (none at first).
	pub(crate) fn new() -> (FaultyStore, Faults) {
		let failing = Faults::default();
		(FaultyStore { inner: MemoryStorageAdaptor::new(), failing: failing.clone() }, failing)
	}

	fn check_write(&self, partition: u8) -> anyhow::Result<()> {
		if self.failing.lock().unwrap().contains(&partition) {
			bail!("injected write failure in partition {}", partition);
		}
		Ok(())
	}
}

/// From now on, fail every write to `partitions`, and only those.
pub(crate) fn fail_writes(faults: &Faults, partitions: &[u8]) {
	*faults.lock().unwrap() = partitions.to_vec();
}

#[async_trait]
impl StorageAdaptor for FaultyStore {
	async fn put(&mut self, record: Record) -> anyhow::Result<()> {
		self.check_write(record.partition)?;
		self.inner.put(record).await
	}

	async fn get(&self, partition: u8, pk: &[u8]) -> anyhow::Result<Option<Record>> {
		self.inner.get(partition, pk).await
	}

	async fn delete(&mut self, partition: u8, pk: &[u8]) -> anyhow::Result<Option<Record>> {
		self.check_write(partition)?;
		self.inner.delete(partition, pk).await
	}

	async fn query_sorted<R: QueryRange>(&self, query: Query<R>)
		-> anyhow::Result<Vec<Record>>
	{
		self.inner.query_sorted(query).await
	}

	async fn get_all(&self, partition: u8) -> anyhow::Result<Vec<Record>> {
		self.inner.get_all(partition).await
	}
}
