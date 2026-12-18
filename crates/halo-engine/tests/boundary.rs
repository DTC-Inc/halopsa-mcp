//! The engine's boundary, kept by a test: no storage, no HTTP serving, no token holder among its dependencies.
#[test]
fn the_engine_depends_on_no_storage_server_or_token_crate() {
    let manifest = include_str!("../Cargo.toml");
    let deps: String = manifest
        .lines()
        .skip_while(|l| !l.starts_with("[dependencies]"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        deps.contains("async-trait"),
        "the test read the dependency table: {deps}"
    );
    for banned in [
        "sqlx",
        "axum",
        "reqwest",
        "hyper",
        "hmcp-platform",
        "hmcp-store",
        "hmcp-oauth",
        "tokio-postgres",
    ] {
        assert!(
            !deps.contains(banned),
            "halo-engine must not depend on {banned}"
        );
    }
}
