// Expose tracked workspace packages to the resolver as virtual Node package links.
// Package entry points, exports and conditions stay the resolver's responsibility.
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oxc_resolver::{FileMetadata, FileSystem, FileSystemOs, ResolveError};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::Value;

use crate::universe::Universe;

#[derive(Clone)]
pub struct Workspace {
    root: PathBuf,
    packages: Arc<FxHashMap<String, Option<PathBuf>>>,
    snapshot_paths: Option<Arc<FxHashSet<String>>>,
}

pub fn package_name(specifier: &str) -> Option<&str> {
    let mut segments = specifier.split('/');
    let first = segments.next()?;
    let length = if first.starts_with('@') {
        let second = segments.next()?;
        if !package_segment(second) || first.len() == 1 {
            return None;
        }
        first.len() + 1 + second.len()
    } else {
        first.len()
    };
    package_segment(first).then(|| &specifier[..length])
}

fn package_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..") && !segment.contains('\\')
}

impl Workspace {
    pub fn discover(universe: &Universe, directories: &[String]) -> Self {
        let mut packages = FxHashMap::default();
        for file in &universe.files_sorted {
            if file.rsplit('/').next() != Some("package.json") {
                continue;
            }
            let directory = crate::model::parent_of(file);
            if !directories.is_empty()
                && !directories.iter().any(|dir| {
                    let dir = dir.trim_start_matches("./").trim_end_matches('/');
                    (dir == "." && directory.is_empty()) || dir == directory
                })
            {
                continue;
            }
            if let Ok(text) = universe.load_text(file)
                && let Ok(manifest) = serde_json::from_str::<Value>(&text)
                && let Some(name) = manifest.get("name").and_then(Value::as_str)
                && package_name(name) == Some(name)
            {
                // Multiple owners make a bare package import ambiguous.
                packages
                    .entry(name.to_string())
                    .and_modify(|owner| *owner = None)
                    .or_insert_with(|| Some(universe.root.join(directory)));
            }
        }
        Self {
            root: universe.root.clone(),
            packages: Arc::new(packages),
            snapshot_paths: None,
        }
    }

    pub fn within_snapshot(mut self, universe: &Universe) -> Self {
        self.snapshot_paths = Some(Arc::new(
            universe
                .files
                .iter()
                .chain(&universe.dirs)
                .cloned()
                .collect(),
        ));
        self
    }

    fn admitted(&self, path: &Path) -> io::Result<()> {
        if let Some(paths) = &self.snapshot_paths {
            let rel = path.strip_prefix(&self.root).ok().and_then(Path::to_str);
            if !rel.is_some_and(|rel| paths.contains(rel)) {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
        }
        Ok(())
    }

    pub fn owns(&self, specifier: &str) -> bool {
        package_name(specifier).is_some_and(|name| self.packages.contains_key(name))
    }

    fn dependency_path<'p>(&self, path: &'p Path) -> Option<&'p str> {
        let path = path.strip_prefix(&self.root).ok()?.to_str()?;
        path.strip_prefix("node_modules/")
            .or_else(|| path.split_once("/node_modules/").map(|(_, rest)| rest))
    }

    fn link(&self, path: &Path) -> Option<(PathBuf, bool)> {
        let rest = self.dependency_path(path)?;
        let name = package_name(rest)?;
        let package = self.packages.get(name)?.as_ref()?;
        let tail = rest.get(name.len()..)?.trim_start_matches('/');
        Some((package.join(tail), tail.is_empty()))
    }

    fn virtual_directory(&self, path: &Path) -> bool {
        if self.packages.is_empty() || !path.starts_with(&self.root) {
            return false;
        }
        if path.ends_with("node_modules") {
            return true;
        }
        self.dependency_path(path).is_some_and(|scope| {
            scope.starts_with('@')
                && !scope.contains('/')
                && self.packages.keys().any(|name| {
                    name.starts_with(scope) && name.as_bytes().get(scope.len()) == Some(&b'/')
                })
        })
    }
}

impl FileSystem for Workspace {
    fn new() -> Self {
        Self {
            root: PathBuf::new(),
            packages: Arc::default(),
            snapshot_paths: None,
        }
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let link = self.link(path);
        let target = link.as_ref().map_or(path, |(target, _)| target);
        self.admitted(target)?;
        std::fs::read(target)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        FileSystemOs::validate_string(self.read(path)?)
    }

    fn metadata(&self, path: &Path) -> io::Result<FileMetadata> {
        if let Some((target, _)) = self.link(path) {
            self.admitted(&target)?;
            return FileSystemOs::metadata(&target);
        }
        if self.virtual_directory(path) {
            return Ok(FileMetadata::new(false, true, false));
        }
        self.admitted(path)?;
        FileSystemOs::metadata(path)
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileMetadata> {
        if let Some((target, is_link)) = self.link(path) {
            self.admitted(&target)?;
            return if is_link {
                Ok(FileMetadata::new(false, false, true))
            } else {
                FileSystemOs::symlink_metadata(&target)
            };
        }
        if self.virtual_directory(path) {
            return Ok(FileMetadata::new(false, true, false));
        }
        self.admitted(path)?;
        FileSystemOs::symlink_metadata(path)
    }

    fn read_link(&self, path: &Path) -> Result<PathBuf, ResolveError> {
        if let Some((target, is_link)) = self.link(path) {
            return if is_link {
                Ok(target)
            } else {
                FileSystemOs::read_link(&target)
            };
        }
        FileSystemOs::read_link(path)
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        if let Some((target, _)) = self.link(path) {
            self.admitted(&target)?;
            return std::fs::canonicalize(target);
        }
        if self.virtual_directory(path) {
            return Ok(path.to_path_buf());
        }
        self.admitted(path)?;
        std::fs::canonicalize(path)
    }
}
