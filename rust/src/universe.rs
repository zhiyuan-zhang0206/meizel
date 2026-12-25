use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::parent_of;

pub const MANIFEST: &str = "meizel.toml";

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
    pub fn from_repo(root: &Path) -> Result<Self> {
        let output = Command::new("git")
            .args(["-C", &root.to_string_lossy(), "ls-files", "-z"])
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

        Ok(Self {
            root: root.to_path_buf(),
            files,
            files_sorted,
            dirs,
            children,
            manifest_dirs,
            raw_ls_files,
        })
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
}
