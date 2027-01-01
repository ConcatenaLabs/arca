//! Settled cursors wait on the whole cluster. The visibility checks need
//! a superuser on the throwaway cluster named by `ARCA_TEST_POSTGRES`.

mod common;

use common::db::TestDb;
use server::Store;

async fn session(url: &str) -> tokio_postgres::Client {
	let (client, conn) = tokio_postgres::connect(url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(conn);
	client
}

#[tokio::test]
async fn cursor_lag_follows_the_oldest_write_across_databases_when_visible() {
	let db = TestDb::new().await;
	let other = TestDb::new().await;
	let local = session(&db.url).await;
	let remote = session(&other.url).await;
	let name: String = remote.query_one("SELECT current_database()", &[]).await.unwrap().get(0);

	// Use a role without access to other sessions' start times. All
	// changes to privileges are confined to this test's own database.
	local.batch_execute("GRANT CREATE ON SCHEMA public TO pg_read_all_settings;
		GRANT SELECT ON arca_schema TO pg_read_all_settings").await.unwrap();
	let url = format!("{}?options=-crole%3Dpg_read_all_settings", db.url);
	let restricted = Store::connect(&url).await.unwrap();

	// The first transaction to start takes its id second.
	local.batch_execute("BEGIN; SELECT 1").await.unwrap();
	assert_eq!(db.store.cursor_lag().await, None);
	remote.batch_execute("BEGIN; CREATE TEMP TABLE held (n int)").await.unwrap();
	local.batch_execute("CREATE TEMP TABLE younger (n int)").await.unwrap();
	tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	let (age, database) = db.store.cursor_lag().await.unwrap();
	assert_eq!(database, name);
	assert!(age >= 1);
	assert_eq!(restricted.cursor_lag().await, None);
	local.batch_execute("ROLLBACK").await.unwrap();

	// No access to the view at all still leaves the pool usable.
	local.batch_execute("REVOKE SELECT ON pg_catalog.pg_stat_activity FROM PUBLIC").await.unwrap();
	let error = session(&url).await.query("SELECT * FROM pg_stat_activity", &[]).await.unwrap_err();
	assert_eq!(error.code(), Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE));
	assert_eq!(restricted.cursor_lag().await, None);
	assert_eq!(restricted.settled_start().await.unwrap(), db.store.settled_start().await.unwrap());
	remote.batch_execute("ROLLBACK").await.unwrap();
	assert_eq!(db.store.cursor_lag().await, None);
}
