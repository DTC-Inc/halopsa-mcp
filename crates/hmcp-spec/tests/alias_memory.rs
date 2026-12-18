//! Security review 2, N2, measured: a document of one big anchored scalar and many aliases is refused before it is built, and the
//! process's memory stays flat. Its own test binary with one test, so no other test's memory is in the number.
use hmcp_spec::parse;

fn rss_kb() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

fn alias_doc(scalar_bytes: usize, aliases: usize) -> String {
    format!("openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx-big: &a \"{}\"\nx-copies:\n{}", "a".repeat(scalar_bytes), "  - *a\n".repeat(aliases))
}

#[test]
fn one_big_anchored_scalar_with_many_aliases_is_refused_before_it_is_built_and_memory_stays_flat() {
    let doc = alias_doc(1_000_000, 300);
    assert!(doc.len() < 1_100_000, "a document of about a megabyte");
    let before = rss_kb();
    let err = parse(doc.as_bytes()).unwrap_err().to_string();
    let grew = rss_kb().saturating_sub(before) / 1024;
    assert!(err.contains("alias"), "{err}");
    // Built, it was 1 MB per alias: 313 MB for this document (the reviewer's probe).
    assert!(grew < 40, "memory grew by {grew} MB");
    // The reviewer's worse case, inside the 40 MB fetch cap: a 20 MB scalar and two million aliases.
    let huge = alias_doc(20_000_000, 2_000_000);
    let before = rss_kb();
    let err = parse(huge.as_bytes()).unwrap_err().to_string();
    let grew = rss_kb().saturating_sub(before) / 1024;
    assert!(err.contains("alias"), "{err}");
    assert!(
        grew < 100,
        "the 20 MB scalar document stays bounded too: grew by {grew} MB"
    );
}
