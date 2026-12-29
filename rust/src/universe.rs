use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::parent_of;

pub const MANIFEST: &str = "meizel.toml";

const SKIP_WALK_DIRS: &[&str] = &[
    ".git",
    ".venv",
    ".worktrees",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "tmp",
    "dist",
    "build",
];

pub fn walk_non_git_files(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![(String::new(), root.to_path_buf())];
    while let Some((rel_dir, abs_dir)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&abs_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if SKIP_WALK_DIRS.contains(&name.as_str()) {
                continue;
            }
            if name.starts_with('.') && name != ".python-version" {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            if ft.is_dir() {
                stack.push((rel, entry.path()));
            } else if ft.is_file() {
                found.push(rel);
            }
        }
    }
    found.sort();
    found
}

#[derive(Debug)]
pub struct Universe {
    pub root: PathBuf,
    pub files: FxHashSet<String>,
    pub files_sorted: Vec<String>,
    pub dirs: FxHashSet<String>,
    pub children: FxHashMap<String, Vec<String>>,
    pub manifest_dirs: Vec<String>,
    pub raw_ls_files: Vec<u8>,
}

impl Universe {
    pub fn non_git(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            files: FxHashSet::default(),
            files_sorted: Vec::new(),
            dirs: FxHashSet::default(),
            children: FxHashMap::default(),
            manifest_dirs: Vec::new(),
            raw_ls_files: Vec::new(),
        }
    }

    pub fn from_parts(root: PathBuf, raw_ls_files: Vec<u8>, files_sorted: Vec<String>) -> Self {
        let files: FxHashSet<String> = files_sorted.iter().cloned().collect();
        let mut children_sets: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();
        children_sets.entry(String::new()).or_default();
        let mut manifest_dirs_set: FxHashSet<String> = FxHashSet::default();
        for path in &files_sorted {
            let parts: Vec<&str> = path.split('/').collect();
            for depth in 0..parts.len() {
                let directory = parts[..depth].join("/");
                let name = parts[depth];
                if depth == parts.len() - 1 && name == MANIFEST {
                    manifest_dirs_set.insert(directory);
                    continue;
                }
                children_sets
                    .entry(directory)
                    .or_default()
                    .insert(name.to_string());
                if depth < parts.len() - 1 {
                    children_sets.entry(parts[..=depth].join("/")).or_default();
                }
            }
        }
        let dirs: FxHashSet<String> = children_sets.keys().cloned().collect();
        let mut children: FxHashMap<String, Vec<String>> = FxHashMap::default();
        for (dir, set) in children_sets {
            let mut v: Vec<String> = set.into_iter().collect();
            v.sort();
            children.insert(dir, v);
        }
        let mut manifest_dirs: Vec<String> = manifest_dirs_set.into_iter().collect();
        manifest_dirs.sort();
        Self {
            root,
            files,
            files_sorted,
            dirs,
            children,
            manifest_dirs,
            raw_ls_files,
        }
    }

    pub fn from_non_git(root: &Path) -> Self {
        let files_sorted = walk_non_git_files(root);
        Self::from_parts(root.to_path_buf(), Vec::new(), files_sorted)
    }

    pub fn from_repo(root: &Path) -> Result<Self> {
        Self::from_repo_with_untracked(root, false)
    }

    pub fn from_repo_with_untracked(root: &Path, include_untracked: bool) -> Result<Self> {
        if include_untracked && fast_git_common_dir(root).is_none() {
            return Ok(Self::from_non_git(root));
        }
        let mut cmd = Command::new("git");
        cmd.args(["-C", &root.to_string_lossy(), "ls-files", "-z"]);
        if include_untracked {
            cmd.args(["--cached", "--others", "--exclude-standard"]);
        }
        let output = cmd
            .output()
            .with_context(|| format!("failed to run git ls-files in {}", root.display()))?;
        if !output.status.success() {
            bail!(
                "git ls-files failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let raw_ls_files = output.stdout;
        let mut names: Vec<String> = raw_ls_files
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8(s.to_vec()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("non-UTF-8 path in git ls-files")?;
        names.sort();
        names.dedup();

        // Parallel regular-file & link-free check (mirrors checkout._regular_paths)
        let dir_flags: FxHashSet<String> = names
            .iter()
            .flat_map(|n| {
                let mut v = Vec::new();
                let mut d = parent_of(n);
                while !d.is_empty() {
                    v.push(d.to_string());
                    d = parent_of(d);
                }
                v
            })
            .collect();
        let symlink_dirs: FxHashSet<String> = dir_flags
            .par_iter()
            .filter(|d| {
                fs::symlink_metadata(root.join(d.as_str()))
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(true)
            })
            .cloned()
            .collect();

        let files_sorted: Vec<String> = names
            .into_par_iter()
            .filter(|name| {
                let Ok(meta) = fs::symlink_metadata(root.join(name)) else {
                    return false;
                };
                if !meta.file_type().is_file() {
                    return false;
                }
                let mut d = parent_of(name);
                while !d.is_empty() {
                    if symlink_dirs.contains(d) {
                        return false;
                    }
                    d = parent_of(d);
                }
                true
            })
            .collect();

        Ok(Self::from_parts(
            root.to_path_buf(),
            raw_ls_files,
            files_sorted,
        ))
    }

    pub fn files_ending(&self, suffixes: &[&str]) -> Vec<String> {
        self.files_sorted
            .iter()
            .filter(|p| suffixes.iter().any(|s| p.ends_with(s)))
            .cloned()
            .collect()
    }

    pub fn load_text(&self, rel: &str) -> std::io::Result<String> {
        fs::read_to_string(self.root.join(rel))
    }

    pub fn untracked_files(&self, suffixes: &[&str]) -> Vec<String> {
        let output = Command::new("git")
            .args([
                "-C",
                &self.root.to_string_lossy(),
                "ls-files",
                "-z",
                "--others",
                "--exclude-standard",
            ])
            .output();
        let Ok(out) = output else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let mut found: Vec<String> = out
            .stdout
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| String::from_utf8(s.to_vec()).ok())
            .filter(|p| {
                let name = p.rsplit('/').next().unwrap_or(p);
                name == MANIFEST || suffixes.iter().any(|suf| p.ends_with(suf))
            })
            .collect();
        found.sort();
        found
    }

    pub fn git_toplevel(base: &Path) -> Result<PathBuf> {
        let out = Command::new("git")
            .args([
                "-C",
                &base.to_string_lossy(),
                "rev-parse",
                "--show-toplevel",
            ])
            .output()
            .context("failed to run git rev-parse --show-toplevel")?;
        if !out.status.success() {
            bail!(
                "not a git repository: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let p = String::from_utf8(out.stdout)
            .context("non-UTF-8 git toplevel")?
            .trim()
            .to_string();
        fs::canonicalize(&p).with_context(|| format!("cannot canonicalize {p}"))
    }

    pub fn git_head_rev(&self) -> String {
        if let Some(rev) = fast_git_head_rev(&self.root) {
            return rev;
        }
        let out = Command::new("git")
            .args([
                "-C",
                &self.root.to_string_lossy(),
                "rev-parse",
                "--verify",
                "HEAD",
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            _ => "not-provided".to_string(),
        }
    }

    pub fn run_git(&self, args: &[&str]) -> Result<Vec<u8>> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .output()
            .with_context(|| format!("failed to run git {args:?}"))?;
        if !out.status.success() {
            bail!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(out.stdout)
    }

    pub fn run_git_text(&self, args: &[&str]) -> Result<String> {
        let bytes = self.run_git(args)?;
        String::from_utf8(bytes).context("non-UTF-8 git output")
    }

    pub fn git_common_dir(&self) -> Option<PathBuf> {
        fast_git_common_dir(&self.root)
    }

    pub fn git_show(&self, rev: &str, rel: &str) -> Option<String> {
        let spec = format!("{rev}:{rel}");
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(["show", &spec])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()
    }

    pub fn grep_files(&self, marker: &str, suffixes: &[&str]) -> Vec<String> {
        let mut args = vec!["grep", "-l", "-F", "-z", "--", marker];
        let globs: Vec<String> = suffixes.iter().map(|s| format!("*{s}")).collect();
        for g in &globs {
            args.push(g.as_str());
        }
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(&args)
            .output();
        let Ok(out) = out else {
            return Vec::new();
        };
        if !out.status.success() && out.status.code() != Some(1) {
            return Vec::new();
        }
        let mut found: Vec<String> = out
            .stdout
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| String::from_utf8(s.to_vec()).ok())
            .filter(|p| self.files.contains(p))
            .collect();
        found.sort();
        found.dedup();
        found
    }

    pub fn write_text(&self, rel: &str, text: &str) -> std::io::Result<()> {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(full, text)
    }

    pub fn apply_writes(
        &self,
        writes: &std::collections::BTreeMap<PathBuf, String>,
        deletes: &[PathBuf],
    ) -> std::io::Result<()> {
        for (path, text) in writes {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, text)?;
        }
        for path in deletes {
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    pub fn checkout_worktree(&self, git_ref: &str) -> Result<TempWorktree> {
        if git_ref.starts_with('-') {
            bail!("{git_ref}: not a git ref");
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let parent =
            std::env::temp_dir().join(format!("meizel-base-{}-{nanos}", std::process::id()));
        let target = parent.join("base");
        fs::create_dir_all(&parent)?;
        let res = self.run_git(&[
            "worktree",
            "add",
            "--detach",
            &target.to_string_lossy(),
            git_ref,
        ]);
        if let Err(e) = res {
            let _ = fs::remove_dir_all(&parent);
            return Err(e);
        }
        let universe = match Universe::from_repo(&target) {
            Ok(u) => u,
            Err(e) => {
                let _ = self.run_git(&["worktree", "remove", "--force", &target.to_string_lossy()]);
                let _ = fs::remove_dir_all(&parent);
                return Err(e);
            }
        };
        Ok(TempWorktree {
            repo_root: self.root.clone(),
            parent,
            target,
            universe,
        })
    }
}

/// Resolves `HEAD` directly from `.git` when possible (avoids spawning `git rev-parse`).
fn fast_git_head_rev(root: &Path) -> Option<String> {
    let common_dir = fast_git_common_dir(root)?;
    let dot_git = root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        let content = fs::read_to_string(&dot_git).ok()?;
        let raw = content.lines().next()?.strip_prefix("gitdir:")?.trim();
        let p = PathBuf::from(raw);
        if p.is_absolute() { p } else { root.join(p) }
    };
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = head.trim();
    if let Some(ref_rel) = trimmed.strip_prefix("ref:") {
        let ref_rel = ref_rel.trim();
        let loose = common_dir.join(ref_rel);
        if let Ok(sha) = fs::read_to_string(loose) {
            let s = sha.trim();
            if s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(s.to_string());
            }
        }
        if let Ok(packed) = fs::read_to_string(common_dir.join("packed-refs")) {
            for line in packed.lines() {
                if line.starts_with('#') || line.starts_with('^') {
                    continue;
                }
                if let Some((sha, name)) = line.split_once(' ')
                    && name.trim() == ref_rel
                    && sha.len() == 40
                    && sha.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Some(sha.to_string());
                }
            }
        }
        return None;
    }
    if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Resolves the shared git-common-dir only when `root` itself is the git toplevel
/// (matching Python `checkout._common_git_dir`). Avoids spawning `git` on ordinary
/// checkouts and non-git directories.
pub fn fast_git_common_dir(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() && !dot_git.join("commondir").exists() && dot_git.join("HEAD").is_file() {
        return Some(dot_git);
    }
    let resolved = fs::canonicalize(root).ok()?;
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut lines = text.lines();
    let toplevel = lines.next()?;
    let common = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    if fs::canonicalize(toplevel).ok()? != resolved {
        return None;
    }
    let common_path = PathBuf::from(common);
    common_path.is_dir().then_some(common_path)
}

pub struct TempWorktree {
    repo_root: PathBuf,
    parent: PathBuf,
    target: PathBuf,
    pub universe: Universe,
}

impl Drop for TempWorktree {
    fn drop(&mut self) {
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args([
                "worktree",
                "remove",
                "--force",
                &self.target.to_string_lossy(),
            ])
            .output();
        let _ = fs::remove_dir_all(&self.parent);
    }
}

pub(crate) fn path_glob(pattern: &str) -> Result<regex::Regex, regex::Error> {
    let mut expression = String::from("^");
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' if chars.next_if_eq(&'*').is_some() => {
                if chars.next_if_eq(&'/').is_some() {
                    expression.push_str("(?:.*/)?");
                } else {
                    expression.push_str(".*");
                }
            }
            '*' => expression.push_str("[^/]*"),
            '?' => expression.push_str("[^/]"),
            ch => expression.push_str(&regex::escape(&ch.to_string())),
        }
    }
    expression.push('$');
    regex::Regex::new(&expression)
}
