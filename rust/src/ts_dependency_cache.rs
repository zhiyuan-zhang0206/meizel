//! Persist scanner facts separately from graph projection and CLI output.

use std::collections::BTreeMap;
use std::fs;

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::cmd_tests::{cache_get_many, cache_put_many};
use crate::policy::Policy;
use crate::scan_cache::{ScanCacheContext, current_exe_sig};
use crate::test_dependencies::regular_digests;
use crate::ts_config::{is_project, load_ts_config};
use crate::ts_scanner::{RawSources, TypeScriptDependencies, scan_dependencies, scan_source};
use crate::universe::Universe;

struct CacheInput {
    key: String,
    contents: BTreeMap<String, String>,
    scanner: String,
}

fn cache_input(
    universe: &Universe,
    paths: &[String],
    policy: &Policy,
    include_tests: bool,
    digests: &BTreeMap<String, String>,
) -> Option<CacheInput> {
    let config = load_ts_config(policy).ok()?;
    let scanner = serde_json::to_string(&current_exe_sig()?).ok()?;
    let identity = serde_json::to_vec(&(
        &universe.root,
        &scanner,
        &config.package_dirs,
        &config.aliases,
        include_tests,
        paths,
    ))
    .ok()?;
    let mut digest = Sha256::new_with_prefix(identity);
    let mut contents = BTreeMap::new();
    for path in &universe.files_sorted {
        let (content, _) = digests.get(path)?.strip_prefix("raw:")?.split_once(':')?;
        digest.update(path.as_bytes());
        digest.update(b"\0");
        digest.update(content.as_bytes());
        digest.update(b"\0");
        contents.insert(path.clone(), content.to_owned());
    }
    Some(CacheInput {
        key: format!("tsdeps:rs:v1:{:x}", digest.finalize()),
        contents,
        scanner,
    })
}

fn raw_sources(
    universe: &Universe,
    paths: &[String],
    input: &CacheInput,
    include_tests: bool,
) -> RawSources {
    let keys: Vec<_> = paths
        .iter()
        .map(|path| {
            let content = input.contents.get(path)?;
            let identity =
                serde_json::to_vec(&(&input.scanner, path, content, include_tests)).ok()?;
            Some(format!("tsraw:rs:v1:{:x}", Sha256::digest(identity)))
        })
        .collect();
    let wanted: Vec<_> = keys.iter().flatten().cloned().collect();
    let stored = cache_get_many(universe, &wanted);
    let scanned: Vec<_> = paths
        .par_iter()
        .zip(keys)
        .map(|(path, key)| {
            if let Some(value) = key.as_ref().and_then(|key| stored.get(key))
                && let Ok(facts) = serde_json::from_str(value)
            {
                return ((path.clone(), facts), None);
            }
            let Ok(bytes) = fs::read(universe.root.join(path)) else {
                return ((path.clone(), None), None);
            };
            let facts = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|source| scan_source(path, source, include_tests));
            // Only attach facts to the source bytes that the lookup named.
            let pending = key
                .filter(|_| input.contents[path] == format!("{:x}", Sha256::digest(&bytes)))
                .and_then(|key| Some((key, serde_json::to_string(&facts).ok()?)));
            ((path.clone(), facts), pending)
        })
        .collect();
    let (sources, updates): (Vec<_>, Vec<_>) = scanned.into_iter().unzip();
    cache_put_many(universe, &updates.into_iter().flatten().collect());
    sources
}

pub(crate) fn scan_dependencies_cached(
    universe: &Universe,
    paths: &[String],
    policy: &Policy,
    include_tests: bool,
    digests: Option<&BTreeMap<String, String>>,
    use_cache: bool,
) -> TypeScriptDependencies {
    if !use_cache
        || (paths.is_empty() && !universe.files_sorted.iter().any(|path| is_project(path)))
    {
        return scan_dependencies(universe, paths, policy, include_tests, None);
    }
    let cache = ScanCacheContext::open(&universe.root, false);
    let current;
    let digests = if let Some(digests) = digests {
        digests
    } else if let Ok(digests) = regular_digests(&universe.root, &universe.files_sorted, &cache) {
        current = digests;
        &current
    } else {
        return scan_dependencies(universe, paths, policy, include_tests, None);
    };
    let Some(input) = cache_input(universe, paths, policy, include_tests, digests) else {
        return scan_dependencies(universe, paths, policy, include_tests, None);
    };
    let key = input.key.clone();
    if let Some(value) = cache_get_many(universe, std::slice::from_ref(&key)).get(&key)
        && let Ok(scan) = serde_json::from_str(value)
    {
        return scan;
    }
    let sources = raw_sources(universe, paths, &input, include_tests);
    let scan = scan_dependencies(universe, paths, policy, include_tests, Some(sources));
    // The planner normally provides a stable snapshot. Also guard ordinary, writable
    // queries from saving a record under contents that changed during the scan.
    if let Ok(current) = regular_digests(&universe.root, &universe.files_sorted, &cache)
        && cache_input(universe, paths, policy, include_tests, &current)
            .is_some_and(|next| next.key == key)
        && let Ok(value) = serde_json::to_string(&scan)
    {
        cache_put_many(universe, &BTreeMap::from([(key, value)]));
    }
    scan
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::cmd_tests::cache_items;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Repo(PathBuf);

    impl Repo {
        fn new() -> Self {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("meizel-ts-cache-{}-{id}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            assert!(
                Command::new("git")
                    .args(["init", "-q"])
                    .arg(&root)
                    .status()
                    .unwrap()
                    .success()
            );
            Self(root)
        }

        fn write(&self, file: &str, text: &str) {
            fs::write(self.0.join(file), text).unwrap();
        }

        fn scan(&self, include_tests: bool, use_cache: bool) -> TypeScriptDependencies {
            let universe = Universe::from_repo_with_untracked(&self.0, true).unwrap();
            let paths = universe.files_ending(&[".ts"]);
            scan_dependencies_cached(
                &universe,
                &paths,
                &Policy::default(),
                include_tests,
                None,
                use_cache,
            )
        }

        fn cache(&self, prefix: &str) -> BTreeMap<String, String> {
            let universe = Universe::from_repo_with_untracked(&self.0, true).unwrap();
            cache_items(&universe, prefix)
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sqlite_dependency_cache_tracks_source_and_resolver_inputs() {
        let repo = Repo::new();
        repo.write("a.ts", "export const value = 1;");
        repo.write("b.ts", "export const value = 2;");
        repo.write(
            "src.test.ts",
            "import {test} from 'vitest'; import {value} from '@value'; test.skip('value', () => value);",
        );
        let config = |target| {
            format!(
                r#"{{"compilerOptions":{{"baseUrl":".","paths":{{"@value":["./{target}.ts"]}}}}}}"#
            )
        };
        repo.write("tsconfig.json", &config("a"));
        let first = repo.scan(true, true);
        let source = "src.test.ts";
        let targets = |scan: &TypeScriptDependencies| {
            scan.sources[source]
                .imports
                .iter()
                .find(|import| import.specifier == "@value")
                .unwrap()
                .targets
                .clone()
        };
        assert_eq!(targets(&first), BTreeSet::from(["a.ts".to_owned()]));
        assert_eq!(first.runner_facts[source].native_reasons, ["test-skip"]);
        let rows = repo.cache("tsdeps:rs:v1:");
        assert_eq!(rows.len(), 1);
        let raw_rows = repo.cache("tsraw:rs:v1:");
        assert_eq!(raw_rows.len(), 3);
        let encoded = rows.values().next().unwrap();
        assert_eq!(
            serde_json::to_string(&repo.scan(true, true)).unwrap(),
            *encoded
        );
        assert_eq!(repo.cache("tsdeps:rs:v1:"), rows);

        repo.write("tsconfig.json", &config("b"));
        assert_eq!(
            targets(&repo.scan(true, false)),
            BTreeSet::from(["b.ts".to_owned()])
        );
        assert_eq!(repo.cache("tsdeps:rs:v1:"), rows);
        assert_eq!(
            targets(&repo.scan(true, true)),
            BTreeSet::from(["b.ts".to_owned()])
        );
        assert_eq!(repo.cache("tsdeps:rs:v1:").len(), 2);
        assert_eq!(repo.cache("tsraw:rs:v1:"), raw_rows);
        assert!(repo.scan(false, true).runner_facts.is_empty());
        assert_eq!(repo.cache("tsdeps:rs:v1:").len(), 3);

        repo.write(
            "src.test.ts",
            "import {value} from './a'; export const result = value;",
        );
        let source_changed = repo.scan(true, true);
        assert!(
            !source_changed.runner_facts[source]
                .native_reasons
                .contains(&"test-skip")
        );
        assert_eq!(repo.cache("tsdeps:rs:v1:").len(), 4);
        let changed_raw_rows = repo.cache("tsraw:rs:v1:");
        assert_eq!(changed_raw_rows.len(), 7);
        assert!(
            raw_rows
                .keys()
                .all(|key| changed_raw_rows.contains_key(key))
        );
    }
}
