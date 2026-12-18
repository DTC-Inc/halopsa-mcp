//! Test helpers for every crate (feature `testing`): a fresh, migrated database per test, and the local keys backend.
//! Without TEST_DATABASE_URL these fail rather than skip, so a green run always means they ran.
use sqlx::{Connection, PgPool};

pub struct TestDb { pub pool: PgPool, pub url: String, name: String, admin: String }

fn admin_url() -> String {
    std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must point at a Postgres (with the vector extension) the tests can create databases in")
}

impl TestDb {
    /// A new database, migrated. Drop it with `drop_db` (a leaked one is harmless: names are random).
    pub async fn new() -> TestDb {
        let admin = admin_url();
        let name = format!("t_{}", uuid::Uuid::new_v4().simple());
        let mut c = sqlx::PgConnection::connect(&admin).await.unwrap();
        sqlx::query(&format!("create database {name}")).execute(&mut c).await.unwrap();
        let mut url = url::Url::parse(&admin).unwrap();
        url.set_path(&format!("/{name}"));
        let pool = PgPool::connect_with(crate::connect_options(url.as_str()).unwrap()).await.unwrap();
        crate::migrate(&pool).await.unwrap();
        TestDb { pool, url: url.to_string(), name, admin }
    }
    pub async fn drop_db(self) {
        self.pool.close().await;
        let mut c = sqlx::PgConnection::connect(&self.admin).await.unwrap();
        sqlx::query(&format!("drop database if exists {} with (force)", self.name)).execute(&mut c).await.unwrap();
    }
}

/// The local keys backend with a fixed test key.
pub fn local_keys() -> std::sync::Arc<dyn crate::keys::Keys> {
    std::sync::Arc::new(crate::keys::LocalKeys::new(&"ab".repeat(32)).unwrap())
}
