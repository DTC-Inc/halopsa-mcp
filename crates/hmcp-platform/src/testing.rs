//! Test helpers for every crate (feature `testing`): a fresh, migrated database per test, and the local keys backend.
//! Without TEST_DATABASE_URL these fail rather than skip, so a green run always means they ran.
use sqlx::{Connection, PgPool};

/// A fresh database owned by a fresh role that is neither a superuser nor BYPASSRLS, which is how the server runs in production.
/// Connecting as the admin would make every isolation test pass for the wrong reason: a superuser reads past row-level security.
pub struct TestDb {
    pub pool: PgPool,
    pub url: String,
    name: String,
    role: String,
    admin: String,
}

fn admin_url() -> String {
    std::env::var("TEST_DATABASE_URL").expect(
        "TEST_DATABASE_URL must point at a Postgres the tests can create databases and roles in",
    )
}

impl TestDb {
    /// A new database and role, migrated. Drop them with `drop_db` (a leaked one is harmless: names are random).
    pub async fn new() -> TestDb {
        let admin = admin_url();
        let id = uuid::Uuid::new_v4().simple().to_string();
        let (name, role) = (format!("t_{id}"), format!("r_{id}"));
        let password = uuid::Uuid::new_v4().simple().to_string();
        let mut c = sqlx::PgConnection::connect(&admin).await.unwrap();
        sqlx::query(&format!("create role {role} login nosuperuser nobypassrls nocreatedb nocreaterole password '{password}'")).execute(&mut c).await.unwrap();
        sqlx::query(&format!("create database {name} owner {role}"))
            .execute(&mut c)
            .await
            .unwrap();
        let mut url = url::Url::parse(&admin).unwrap();
        url.set_path(&format!("/{name}"));
        url.set_username(&role).unwrap();
        url.set_password(Some(&password)).unwrap();
        let pool = PgPool::connect_with(crate::connect_options(url.as_str()).unwrap())
            .await
            .unwrap();
        crate::migrate(&pool).await.unwrap();
        let t = TestDb {
            pool,
            url: url.to_string(),
            name,
            role,
            admin,
        };
        // The proof the rest of the suite stands on: this pool really is subject to row-level security.
        let (sup, byp): (bool, bool) = sqlx::query_as(
            "select rolsuper, rolbypassrls from pg_roles where rolname = current_user",
        )
        .fetch_one(&t.pool)
        .await
        .unwrap();
        assert!(
            !sup && !byp,
            "the test pool must not bypass row-level security"
        );
        t
    }
    pub async fn drop_db(self) {
        self.pool.close().await;
        let mut c = sqlx::PgConnection::connect(&self.admin).await.unwrap();
        sqlx::query(&format!(
            "drop database if exists {} with (force)",
            self.name
        ))
        .execute(&mut c)
        .await
        .unwrap();
        sqlx::query(&format!("drop role if exists {}", self.role))
            .execute(&mut c)
            .await
            .unwrap();
    }
}

/// The local keys backend with a fixed test key.
pub fn local_keys() -> std::sync::Arc<dyn crate::keys::Keys> {
    std::sync::Arc::new(crate::keys::LocalKeys::new(&"ab".repeat(32)).unwrap())
}
