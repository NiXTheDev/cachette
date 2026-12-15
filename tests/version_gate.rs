//! Version/doc drift gate: Cargo.toml, README and Dockerfile must agree.
//!
//! The release workflows read `Cargo.toml`'s package version, and the docs
//! show that same version in health bodies, `--version` output and tag lists.
//! A bump that forgets one of those places is a documentation bug; this test
//! runs in `cargo test` on every PR and push.

use std::path::Path;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn project_file(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn semver_after(text: &str, marker: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(index) = rest.find(marker) {
        let tail = &rest[index + marker.len()..];
        let digits: String = tail
            .chars()
            .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
            .collect();
        let parts: Vec<_> = digits.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|part| !part.is_empty()) {
            found.push(digits);
        }
        rest = tail;
    }
    found
}

#[test]
fn cargo_version_matches_the_compiled_package_version() {
    let manifest = project_file("Cargo.toml");
    let declared = semver_after(&manifest, "version = \"");
    assert!(
        declared.contains(&VERSION.to_owned()),
        "Cargo.toml declares {declared:?}, crate compiled as {VERSION}"
    );
}

#[test]
fn readme_version_examples_match_the_package_version() {
    let readme = project_file("README.md");
    for (marker, label) in [
        ("\"version\":\"", "health JSON example"),
        ("cachette ", "--version example"),
        ("bare-semver tags `", "release tag list"),
    ] {
        let versions = semver_after(&readme, marker);
        assert!(
            versions.iter().all(|version| version == VERSION),
            "README {label} has {versions:?}, expected {VERSION}"
        );
    }
}

#[test]
fn dockerfile_version_example_matches_the_package_version() {
    let dockerfile = project_file("Dockerfile");
    let versions = semver_after(&dockerfile, "cachette ");
    assert!(
        !versions.is_empty(),
        "Dockerfile lost its `cachette <version>` example"
    );
    assert!(
        versions.iter().all(|version| version == VERSION),
        "Dockerfile examples have {versions:?}, expected {VERSION}"
    );
}
