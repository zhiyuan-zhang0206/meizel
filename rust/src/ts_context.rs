// Resolve imports within the project or runner that consumes them.
use super::*;
use crate::ts_scanner::{SourceDependencies, clean_specifier};
use rustc_hash::{FxHashMap, FxHashSet};

const PREFIX: &str = "\0ts-context:";
const MODULE_SUFFIXES: &[&str] = &[
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts",
];

fn context_path(context: &str, path: &str) -> String {
    format!("{PREFIX}{path}\0{context}")
}

pub(super) fn contextual_source(path: &str) -> Option<&str> {
    path.strip_prefix(PREFIX)?
        .split_once('\0')
        .map(|(path, _)| path)
}

pub(super) struct ResolveContext<'a> {
    pub identity: &'a str,
    pub package: &'a str,
    pub roots: BTreeMap<String, BTreeSet<String>>,
    pub aliases: &'a [(String, String)],
    pub project_aliases: &'a [(String, Vec<String>)],
}

#[derive(Default)]
pub(super) struct ContextEdges {
    pub inputs: BTreeMap<String, BTreeSet<String>>,
    pub resolved: BTreeSet<(String, String)>,
    pub missing: BTreeSet<(String, String)>,
    pub unresolved: BTreeSet<(String, String)>,
}

pub(super) struct CandidateInputs<'a> {
    pub sources: &'a BTreeMap<String, SourceDependencies>,
    pub styles: &'a BTreeMap<String, BTreeSet<String>>,
    pub public_urls: &'a BTreeMap<String, BTreeSet<String>>,
    pub files: &'a FxHashSet<String>,
    pub missing_public_urls: &'a BTreeSet<(String, String)>,
}

fn project_targets(aliases: &[(String, Vec<String>)], specifier: &str) -> Option<Vec<String>> {
    let mut preferred = None::<(usize, &str, &[String])>;
    for (pattern, targets) in aliases {
        if pattern == specifier {
            return Some(targets.clone());
        }
        if let Some((prefix, suffix)) = pattern.split_once('*')
            && let Some(capture) = specifier
                .strip_prefix(prefix)
                .and_then(|tail| tail.strip_suffix(suffix))
            && preferred.is_none_or(|(length, _, _)| prefix.len() > length)
        {
            preferred = Some((prefix.len(), capture, targets));
        }
    }
    let (_, captured, targets) = preferred?;
    Some(
        targets
            .iter()
            .map(|target| target.replace('*', captured))
            .collect(),
    )
}

fn module_targets(files: &FxHashSet<String>, target: &str) -> BTreeSet<String> {
    let Some(normalized) = local_path("", target) else {
        return BTreeSet::new();
    };
    if normalized.split('/').any(|part| part == "node_modules") {
        return BTreeSet::new();
    }
    if files.contains(&normalized) {
        return BTreeSet::from([normalized]);
    }
    let mut targets = BTreeSet::new();
    for (extension, replacements) in [
        (".js", &[".ts", ".tsx", ".d.ts"][..]),
        (".jsx", &[".tsx", ".ts", ".d.ts"][..]),
        (".mjs", &[".mts", ".d.mts"][..]),
        (".cjs", &[".cts", ".d.cts"][..]),
    ] {
        if let Some(base) = normalized.strip_suffix(extension) {
            for suffix in replacements {
                let candidate = format!("{base}{suffix}");
                if files.contains(&candidate) {
                    targets.insert(candidate);
                }
            }
        }
    }
    for base in [&normalized, &file(&normalized, "index")] {
        for suffix in MODULE_SUFFIXES {
            let candidate = format!("{base}{suffix}");
            if files.contains(&candidate) {
                targets.insert(candidate);
            }
        }
    }
    targets
}

fn runner_target(aliases: &[(String, String)], specifier: &str) -> Option<String> {
    for (key, target) in aliases {
        if specifier == key {
            return Some(target.clone());
        }
        if let Some(suffix) = specifier
            .strip_prefix(key)
            .and_then(|tail| tail.strip_prefix('/'))
        {
            return Some(file(target, suffix));
        }
    }
    None
}

fn module_edges(
    sources: &CandidateInputs<'_>,
    scope: &ResolveContext<'_>,
    path: &str,
    result: &mut ContextEdges,
) -> Vec<String> {
    let Some(facts) = sources.sources.get(path) else {
        return sources
            .styles
            .get(path)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
    };
    let mut walked = Vec::new();
    for dependency in &facts.imports {
        let specifier = clean_specifier(&dependency.specifier);
        let replacement = runner_target(scope.aliases, specifier);
        let candidates = if let Some(target) = &replacement {
            Some(vec![target.clone()])
        } else if dependency.targets.is_empty() {
            project_targets(scope.project_aliases, specifier)
        } else {
            None
        };
        let targets: BTreeSet<_> = candidates
            .into_iter()
            .flatten()
            .flat_map(|target| module_targets(sources.files, &target))
            .collect();
        let as_bytes = matches!(&dependency.specifier[specifier.len()..], "?raw" | "?url");
        if !targets.is_empty() {
            result
                .resolved
                .insert((path.to_owned(), dependency.specifier.clone()));
            for target in targets.difference(&dependency.targets) {
                let input = if as_bytes {
                    node("bytes", target)
                } else {
                    target.clone()
                };
                result
                    .inputs
                    .entry(path.to_owned())
                    .or_default()
                    .insert(input);
            }
            if !as_bytes {
                walked.extend(targets);
            }
        } else if !path.ends_with(".d.ts") {
            if replacement
                .as_ref()
                .is_some_and(|value| !value.split('/').any(|part| part == "node_modules"))
            {
                result
                    .missing
                    .insert((path.to_owned(), dependency.specifier.clone()));
            } else if dependency.local
                && dependency.targets.is_empty()
                && !specifier.starts_with(['.', '/'])
            {
                result
                    .unresolved
                    .insert((path.to_owned(), dependency.specifier.clone()));
            }
        }
        if !as_bytes {
            walked.extend(dependency.targets.iter().cloned());
        }
    }
    walked
}

pub(super) fn resolve_context(
    sources: &CandidateInputs<'_>,
    scope: &ResolveContext<'_>,
) -> ContextEdges {
    let mut result = ContextEdges::default();
    let mut reverse = FxHashMap::<String, FxHashSet<String>>::default();
    let mut visited: FxHashSet<_> = scope.roots.keys().cloned().collect();
    let mut pending: VecDeque<_> = visited.iter().cloned().collect();
    while let Some(path) = pending.pop_front() {
        let dependencies = module_edges(sources, scope, &path, &mut result);
        for url in sources.public_urls.get(&path).into_iter().flatten() {
            let target = file(scope.package, &format!("public/{url}"));
            if sources.files.contains(&target) {
                result.resolved.insert((path.clone(), url.clone()));
                result
                    .inputs
                    .entry(path.clone())
                    .or_default()
                    .insert(node("bytes", &target));
            } else if sources
                .missing_public_urls
                .contains(&(path.clone(), url.clone()))
            {
                result.unresolved.insert((path.clone(), url.clone()));
            }
        }
        for dependency in dependencies {
            if visited.insert(dependency.clone()) {
                pending.push_back(dependency.clone());
            }
            reverse.entry(dependency).or_default().insert(path.clone());
        }
    }

    // Physical nodes represent the ordinary graph. Only consumers of a
    // contextual input need a node specific to this resolution environment.
    let physical_inputs = std::mem::take(&mut result.inputs);
    let mut affected: FxHashSet<_> = physical_inputs.keys().cloned().collect();
    let mut pending: VecDeque<_> = affected.iter().cloned().collect();
    while let Some(path) = pending.pop_front() {
        let marker = context_path(scope.identity, &path);
        if let Some(inputs) = physical_inputs.get(&path) {
            result
                .inputs
                .entry(marker.clone())
                .or_default()
                .extend(inputs.iter().cloned());
        }
        for root in scope.roots.get(&path).into_iter().flatten() {
            result
                .inputs
                .entry(root.clone())
                .or_default()
                .insert(marker.clone());
        }
        for consumer in reverse.get(&path).into_iter().flatten() {
            result
                .inputs
                .entry(context_path(scope.identity, consumer))
                .or_default()
                .insert(marker.clone());
            if affected.insert(consumer.clone()) {
                pending.push_back(consumer.clone());
            }
        }
    }
    result
}
