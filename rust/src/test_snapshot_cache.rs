//! Reuse raw worktree content digests observed through stable open file handles.
//! A Git blob can differ from the checkout bytes after filters or line-ending conversion.

use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::Path;

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::scan_cache::ScanCacheContext;

fn raw_digest(file: &mut File, meta: &Metadata) -> std::io::Result<String> {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::MetadataExt;
        meta.mode() & 0o111
    };
    #[cfg(not(unix))]
    let mode = {
        let _ = meta;
        0
    };
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(format!("raw:{:x}:{mode:o}", Sha256::digest(data)))
}

pub(super) fn regular_digests(
    root: &Path,
    paths: &[String],
    cache: &ScanCacheContext,
) -> Result<BTreeMap<String, String>, String> {
    #[cfg(unix)]
    if cache.enabled
        && let Some(dir) = &cache.dir
    {
        return unix::regular_digests(
            root,
            paths,
            &dir.join("snapshot-digests-v1.bin"),
            crate::scan_cache::now_ns(),
        );
    }
    #[cfg(not(unix))]
    let _ = cache;
    paths
        .par_iter()
        .map(|path| {
            let read = || {
                let mut file = File::open(root.join(path))?;
                let meta = file.metadata()?;
                raw_digest(&mut file, &meta)
            };
            read()
                .map(|digest| (path.to_owned(), digest))
                .map_err(|_| format!("{path}: cannot read snapshot input"))
        })
        .collect()
}

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::io::{self, ErrorKind};
    use std::os::unix::fs::MetadataExt;

    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::compact_bin;
    use crate::scan_cache::{FileSig, RACY_WINDOW_NS, atomic_write_bin};

    #[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
    struct Fingerprint {
        stat: FileSig,
        device: u64,
        execution: u32,
    }

    impl Fingerprint {
        fn from_metadata(meta: &Metadata) -> io::Result<Self> {
            if !meta.is_file() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "expected regular snapshot input",
                ));
            }
            Ok(Self {
                stat: FileSig {
                    size: meta.len(),
                    mtime_sec: meta.mtime(),
                    mtime_nsec: meta.mtime_nsec() as u32,
                    ctime_sec: meta.ctime(),
                    ctime_nsec: meta.ctime_nsec() as u32,
                    ino: meta.ino(),
                },
                device: meta.dev(),
                execution: meta.mode() & 0o111,
            })
        }

        fn is_stable_at(self, observed_at: i128) -> bool {
            let ctime_ns =
                i128::from(self.stat.ctime_sec) * 1_000_000_000 + i128::from(self.stat.ctime_nsec);
            // A write after capture can share an observed timestamp on a coarse filesystem.
            // Leave a window on both clocks before trusting any newly observed fingerprint.
            observed_at.saturating_sub(RACY_WINDOW_NS) > self.stat.mtime_ns().max(ctime_ns)
        }
    }

    #[derive(Eq, PartialEq, Serialize, Deserialize)]
    struct Entry {
        fingerprint: Fingerprint,
        digest: String,
    }

    fn observe(
        path: &Path,
        previous: Option<&Entry>,
        observed_at: i128,
    ) -> io::Result<(String, Option<Fingerprint>)> {
        // Opening even on a hit preserves the current caller's read access checks.
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let fingerprint = Fingerprint::from_metadata(&meta)?;
        let cacheable = fingerprint.is_stable_at(observed_at);
        if cacheable
            && let Some(entry) = previous
            && entry.fingerprint == fingerprint
        {
            return Ok((entry.digest.clone(), Some(fingerprint)));
        }
        let result = raw_digest(&mut file, &meta)?;
        if cacheable && Fingerprint::from_metadata(&file.metadata()?)? != fingerprint {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "snapshot input changed during read",
            ));
        }
        Ok((result, cacheable.then_some(fingerprint)))
    }

    pub(super) fn regular_digests(
        root: &Path,
        paths: &[String],
        cache_path: &Path,
        observed_at: i128,
    ) -> Result<BTreeMap<String, String>, String> {
        let previous: BTreeMap<String, Entry> = fs::read(cache_path)
            .ok()
            .and_then(|bytes| compact_bin::decode(&bytes).ok())
            .unwrap_or_default();
        let files = paths
            .par_iter()
            .map(|path| {
                observe(&root.join(path), previous.get(path), observed_at)
                    .map(|(digest, fingerprint)| (path, digest, fingerprint))
                    .map_err(|_| format!("{path}: cannot read snapshot input"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let retained = files
            .iter()
            .filter(|(_, _, fingerprint)| fingerprint.is_some())
            .count();
        let changed = retained != previous.len()
            || files.iter().any(|(path, _, fingerprint)| {
                fingerprint.is_some()
                    && *fingerprint != previous.get(path.as_str()).map(|entry| entry.fingerprint)
            });
        if changed {
            let entries: BTreeMap<&str, Entry> = files
                .iter()
                .filter_map(|(path, digest, fingerprint)| {
                    Some((
                        path.as_str(),
                        Entry {
                            fingerprint: (*fingerprint)?,
                            digest: digest.clone(),
                        },
                    ))
                })
                .collect();
            atomic_write_bin(cache_path, &entries);
        }
        Ok(files
            .into_iter()
            .map(|(path, digest, _)| (path.to_owned(), digest))
            .collect())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::{self, FileTimes};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;
    use crate::scan_cache::{RACY_WINDOW_NS, now_ns};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "meizel-snapshot-test-{}-{}",
                std::process::id(),
                now_ns()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reused_snapshot_digests_follow_bytes_mode_and_membership() {
        let temp = TestDirectory::new();
        let root = &temp.0;
        let cache = root.join("digest.bin");
        let input = root.join("input");
        let paths = ["input".into()];
        let first_observation = now_ns();
        fs::write(&input, b"old").unwrap();
        fs::set_permissions(&input, fs::Permissions::from_mode(0o644)).unwrap();

        let first = unix::regular_digests(root, &paths, &cache, first_observation).unwrap();
        assert!(
            !cache.exists(),
            "a recently written input must not seed a cache hit"
        );
        let gather = |paths: &[String]| {
            // Advance the observation clock past the timestamp guard without sleeping.
            unix::regular_digests(root, paths, &cache, now_ns() + 2 * RACY_WINDOW_NS).unwrap()
        };
        assert_eq!(gather(&paths), first);
        assert!(cache.is_file());
        assert_eq!(gather(&paths), first);

        let modified = fs::metadata(&input).unwrap().modified().unwrap();
        fs::write(&input, b"new").unwrap();
        File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .set_times(FileTimes::new().set_modified(modified))
            .unwrap();
        assert_eq!(fs::metadata(&input).unwrap().modified().unwrap(), modified);
        let edited = gather(&paths);
        assert_eq!(
            edited["input"],
            format!("raw:{:x}:0", Sha256::digest(b"new"))
        );
        assert_ne!(first, edited);

        fs::set_permissions(&input, fs::Permissions::from_mode(0o755)).unwrap();
        let executable = gather(&paths);
        assert_eq!(
            executable["input"],
            format!("raw:{:x}:111", Sha256::digest(b"new"))
        );
        assert!(gather(&[]).is_empty());
        fs::write(&cache, b"truncated").unwrap();
        assert_eq!(gather(&paths), executable);
    }
}
