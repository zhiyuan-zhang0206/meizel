// Expose tracked workspace packages to the resolver as virtual Node package links.
// Package entry points, exports and conditions stay the resolver's responsibility.
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oxc_allocator::Allocator;
use oxc_ast::ast::{Expression, ObjectPropertyKind, Statement};
use oxc_parser::Parser;
use oxc_resolver::{FileMetadata, FileSystem, FileSystemOs, ResolveError};
use oxc_span::{GetSpan, SourceType};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::Value;

use crate::universe::Universe;

#[derive(Clone)]
pub struct Workspace {
    root: PathBuf,
    packages: Arc<FxHashMap<String, Option<PathBuf>>>,
    package_roots: Arc<FxHashSet<PathBuf>>,
    manifests: Arc<FxHashMap<PathBuf, FxHashMap<String, bool>>>,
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
        let mut manifests = FxHashMap::default();
        for file in &universe.files_sorted {
            if file.rsplit('/').next() != Some("package.json") {
                continue;
            }
            let directory = crate::model::parent_of(file);
            let Some(manifest) = universe
                .load_text(file)
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            else {
                continue;
            };
            let location = universe.root.join(directory);
            let mut dependencies = FxHashMap::default();
            for field in [
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            ] {
                if let Some(entries) = manifest.get(field).and_then(Value::as_object) {
                    for (name, version) in entries
                        .iter()
                        .filter_map(|(name, version)| Some((name, version.as_str()?)))
                    {
                        let external = !["workspace:", "file:", "link:", "portal:"]
                            .iter()
                            .any(|prefix| version.starts_with(prefix));
                        dependencies
                            .entry(name.clone())
                            .and_modify(|previous| *previous &= external)
                            .or_insert(external);
                    }
                }
            }
            manifests.insert(location.clone(), dependencies);
            if !directories.is_empty()
                && !directories.iter().any(|dir| {
                    let dir = dir.trim_start_matches("./").trim_end_matches('/');
                    (dir == "." && directory.is_empty()) || dir == directory
                })
            {
                continue;
            }
            if let Some(name) = manifest.get("name").and_then(Value::as_str)
                && package_name(name) == Some(name)
            {
                // Multiple owners make a bare package import ambiguous.
                packages
                    .entry(name.to_string())
                    .and_modify(|owner| *owner = None)
                    .or_insert(Some(location));
            }
        }
        Self {
            root: universe.root.clone(),
            package_roots: Arc::new(packages.values().flatten().cloned().collect()),
            packages: Arc::new(packages),
            manifests: Arc::new(manifests),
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

    pub fn external_path(&self, path: &Path) -> bool {
        self.dependency_path(path)
            .and_then(package_name)
            .is_some_and(|name| !self.packages.contains_key(name))
    }

    fn external_config(&self, specifier: &str, config: &Path) -> bool {
        if specifier.starts_with(['.', '/', '#']) || self.owns(specifier) {
            return false;
        }
        let Some(name) = package_name(specifier) else {
            return false;
        };
        config
            .ancestors()
            .skip(1)
            .take_while(|dir| dir.starts_with(&self.root))
            .find_map(|dir| self.manifests.get(dir)?.get(name))
            .is_some_and(|external| *external)
    }

    fn output_source(&self, target: &Path) -> Option<PathBuf> {
        if self.admitted(target).is_ok() || self.snapshot_paths.is_none() {
            return None;
        }
        let dist = target.ancestors().find(|dir| {
            dir.ends_with("dist")
                && dir
                    .parent()
                    .is_some_and(|owner| self.package_roots.contains(owner))
        })?;
        let source = dist
            .parent()?
            .join("src")
            .join(target.strip_prefix(dist).ok()?);
        let text = source.to_str()?;
        for family in [
            &[".d.ts", ".ts", ".tsx", ".js", ".jsx"][..],
            &[".d.mts", ".mts", ".mjs"][..],
            &[".d.cts", ".cts", ".cjs"][..],
        ] {
            if let Some(stem) = family.iter().find_map(|suffix| text.strip_suffix(suffix)) {
                // A generated entry gives us a source edge only when the counterpart is unique.
                let mut candidates = family
                    .iter()
                    .map(|extension| PathBuf::from(format!("{stem}{extension}")))
                    .filter(|candidate| self.admitted(candidate).is_ok());
                let candidate = candidates.next()?;
                return candidates.next().is_none().then_some(candidate);
            }
        }
        (target.extension().is_none() && self.admitted(&source).is_ok()).then_some(source)
    }

    fn config_without_external_bases(&self, path: &Path, text: &str) -> Option<String> {
        if self.snapshot_paths.is_none()
            || path.extension()?.to_str()? != "json"
            || path.ends_with("package.json")
            || !text.contains("extends")
        {
            return None;
        }
        // JSONC spans let us preserve unrelated options, including paths entry order.
        let wrapped = format!("({text}\n)");
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() {
            return None;
        }
        let [Statement::ExpressionStatement(statement)] = parsed.program.body.as_slice() else {
            return None;
        };
        let Expression::ObjectExpression(object) = statement.expression.get_inner_expression()
        else {
            return None;
        };
        let value = &object
            .properties
            .iter()
            .rev()
            .find_map(|property| match property {
                ObjectPropertyKind::ObjectProperty(property)
                    if property.key.static_name().as_deref() == Some("extends") =>
                {
                    Some(property)
                }
                _ => None,
            })?
            .value;
        let entries: Vec<_> = match value {
            Expression::StringLiteral(entry) => vec![entry.value.as_str()],
            Expression::ArrayExpression(array) => array
                .elements
                .iter()
                .map(|entry| match entry.as_expression()? {
                    Expression::StringLiteral(entry) => Some(entry.value.as_str()),
                    _ => None,
                })
                .collect::<Option<_>>()?,
            _ => return None,
        };
        let local = entries
            .iter()
            .copied()
            .filter(|entry| !self.external_config(entry, path))
            .collect::<Vec<_>>();
        if local.len() == entries.len() {
            return None;
        }
        let span = value.span();
        let start = span.start as usize - 1;
        let end = span.end as usize - 1;
        let retained = serde_json::to_string(&local).ok()?;
        Some(format!(
            "{}{retained}{}",
            text.get(..start)?,
            text.get(end..)?
        ))
    }

    fn link(&self, path: &Path) -> Option<(PathBuf, bool)> {
        let rest = self.dependency_path(path)?;
        let name = package_name(rest)?;
        let package = self.packages.get(name)?.as_ref()?;
        let tail = rest.get(name.len()..)?.trim_start_matches('/');
        let target = package.join(tail);
        Some((
            self.output_source(&target).unwrap_or(target),
            tail.is_empty(),
        ))
    }

    pub fn snapshot_source(&self, resolved: &Path) -> Option<PathBuf> {
        self.link(resolved)
            .map(|(target, _)| target)
            .or_else(|| self.output_source(resolved))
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
            package_roots: Arc::default(),
            manifests: Arc::default(),
            snapshot_paths: None,
        }
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mapped = self
            .link(path)
            .map(|(target, _)| target)
            .or_else(|| self.output_source(path));
        let target = mapped.as_deref().unwrap_or(path);
        self.admitted(target)?;
        std::fs::read(target)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        let text = FileSystemOs::validate_string(self.read(path)?)?;
        Ok(self
            .config_without_external_bases(path, &text)
            .unwrap_or(text))
    }

    fn metadata(&self, path: &Path) -> io::Result<FileMetadata> {
        if let Some((target, _)) = self.link(path) {
            self.admitted(&target)?;
            return FileSystemOs::metadata(&target);
        }
        if self.virtual_directory(path) {
            return Ok(FileMetadata::new(false, true, false));
        }
        let mapped = self.output_source(path);
        let target = mapped.as_deref().unwrap_or(path);
        self.admitted(target)?;
        FileSystemOs::metadata(target)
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
        let mapped = self.output_source(path);
        let target = mapped.as_deref().unwrap_or(path);
        self.admitted(target)?;
        FileSystemOs::symlink_metadata(target)
    }

    fn read_link(&self, path: &Path) -> Result<PathBuf, ResolveError> {
        if let Some((target, is_link)) = self.link(path) {
            return if is_link {
                Ok(target)
            } else {
                FileSystemOs::read_link(&target)
            };
        }
        self.admitted(path)?;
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
        let mapped = self.output_source(path);
        let target = mapped.as_deref().unwrap_or(path);
        self.admitted(target)?;
        std::fs::canonicalize(target)
    }
}
