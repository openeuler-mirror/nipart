// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::PathBuf};

use nipart::NetworkState;

const FIXTURE_DIR: &str = "tests/fixtures/schema";

#[test]
fn test_schema_fixtures_round_trip() {
    let fixture_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_DIR);
    let mut fixtures = fs::read_dir(&fixture_dir)
        .unwrap_or_else(|error| {
            panic!("Failed to read {}: {error}", fixture_dir.display())
        })
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .collect::<Vec<_>>();
    fixtures.sort_unstable();

    assert!(!fixtures.is_empty(), "No schema fixtures found");

    for fixture in fixtures {
        let yaml = fs::read_to_string(&fixture).unwrap_or_else(|error| {
            panic!("Failed to read {}: {error}", fixture.display())
        });
        let state =
            NetworkState::new_from_yaml(&yaml).unwrap_or_else(|error| {
                panic!("Failed to parse {}: {error}", fixture.display())
            });
        let serialized = rmsd_yaml::to_string(&state).unwrap_or_else(|error| {
            panic!("Failed to serialize {}: {error}", fixture.display())
        });
        let reparsed =
            NetworkState::new_from_yaml(&serialized).unwrap_or_else(|error| {
                panic!(
                    "Failed to reparse serialized {}: {error}",
                    fixture.display()
                )
            });
        assert_eq!(state, reparsed, "{}", fixture.display());
    }
}
