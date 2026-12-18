// `sqlx::migrate!` reads the migrations folder at compile time; without this a new migration file isn't noticed until some
// other change recompiles the crate.
fn main() {
    println!("cargo:rerun-if-changed=../../migrations");
}
