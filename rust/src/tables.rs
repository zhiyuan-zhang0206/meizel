use std::sync::OnceLock;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::{ItemReads, Language, PurityItem};
use crate::tables_gen::{
    ALLOWED_STDLIB_MODULES, ALWAYS_MODULE_NAMES, BUILTIN_MODULE_NAMES, CHANNEL_MODULES,
    DEFAULT_IMPURE_CALLS, FILESYSTEM_READS, IMPURE_DOTTED_STDLIB_MODULES, IMPURE_STDLIB_MODULES,
    INTERVAL_CLOCKS, METHOD_READS, MethodReadSpec, SEEDABLE_GENERATORS, SLEEP_CALLS,
    STDLIB_MODULE_NAMES, SURFACE_EXACT, SURFACE_PATTERNS, SURFACE_TOP_LEVEL, SurfaceJudgment,
};

pub struct Tables {
    pub stdlib_modules: FxHashSet<&'static str>,
    pub builtin_modules: FxHashSet<&'static str>,
    pub allowed_stdlib: FxHashSet<&'static str>,
    pub impure_stdlib: FxHashSet<&'static str>,
    pub impure_dotted_stdlib: FxHashSet<&'static str>,
    pub default_impure_calls: FxHashSet<&'static str>,
    pub filesystem_reads: FxHashSet<&'static str>,
    pub sleep_calls: FxHashSet<&'static str>,
    pub interval_clocks: FxHashSet<&'static str>,
    pub seedable_generators: FxHashSet<&'static str>,
    pub channel_modules: FxHashSet<&'static str>,
    pub surface_top_level: FxHashSet<&'static str>,
    pub always_module_names: FxHashSet<&'static str>,
    pub surface_exact: FxHashMap<&'static str, SurfaceJudgment>,
    pub surface_patterns: FxHashMap<&'static str, Vec<(&'static str, SurfaceJudgment)>>,
    pub method_reads: FxHashMap<&'static str, MethodReadSpec>,
}

#[derive(Debug, Clone)]
pub struct Reading {
    pub name: String,
    pub judgment: SurfaceJudgment,
}

pub fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut surface_exact = FxHashMap::default();
        for &(k, v) in SURFACE_EXACT {
            surface_exact.insert(k, v);
        }
        let mut surface_patterns: FxHashMap<&'static str, Vec<(&'static str, SurfaceJudgment)>> =
            FxHashMap::default();
        for &(m, p, j) in SURFACE_PATTERNS {
            surface_patterns.entry(m).or_default().push((p, j));
        }
        let mut method_reads = FxHashMap::default();
        for m in METHOD_READS {
            method_reads.insert(m.attr, *m);
        }
        Tables {
            stdlib_modules: STDLIB_MODULE_NAMES.iter().copied().collect(),
            builtin_modules: BUILTIN_MODULE_NAMES.iter().copied().collect(),
            allowed_stdlib: ALLOWED_STDLIB_MODULES.iter().copied().collect(),
            impure_stdlib: IMPURE_STDLIB_MODULES.iter().copied().collect(),
            impure_dotted_stdlib: IMPURE_DOTTED_STDLIB_MODULES.iter().copied().collect(),
            default_impure_calls: DEFAULT_IMPURE_CALLS.iter().copied().collect(),
            filesystem_reads: FILESYSTEM_READS.iter().copied().collect(),
            sleep_calls: SLEEP_CALLS.iter().copied().collect(),
            interval_clocks: INTERVAL_CLOCKS.iter().copied().collect(),
            seedable_generators: SEEDABLE_GENERATORS.iter().copied().collect(),
            channel_modules: CHANNEL_MODULES.iter().copied().collect(),
            surface_top_level: SURFACE_TOP_LEVEL.iter().copied().collect(),
            always_module_names: ALWAYS_MODULE_NAMES.iter().copied().collect(),
            surface_exact,
            surface_patterns,
            method_reads,
        }
    })
}

pub fn fnmatch_case(text: &str, pattern: &str) -> bool {
    let t = text.as_bytes();
    let p = pattern.as_bytes();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn judged(dotted: &str) -> Option<Reading> {
    let t = tables();
    let head = dotted.split('.').next()?;
    if !t.surface_top_level.contains(head) {
        return None;
    }
    let parts: Vec<&str> = dotted.split('.').collect();
    for end in (2..=parts.len()).rev() {
        let name = parts[..end].join(".");
        if let Some(&j) = t.surface_exact.get(name.as_str()) {
            return Some(Reading { name, judgment: j });
        }
        let module = parts[..end - 1].join(".");
        let member = parts[end - 1];
        if let Some(pats) = t.surface_patterns.get(module.as_str()) {
            for &(pat, j) in pats {
                if fnmatch_case(member, pat) {
                    return Some(Reading { name, judgment: j });
                }
            }
        }
    }
    None
}

pub fn unjudged(dotted: &str) -> bool {
    let t = tables();
    let parts: Vec<&str> = dotted.split('.').collect();
    if parts.is_empty() || !t.surface_top_level.contains(parts[0]) {
        return false;
    }
    if judged(dotted).is_some() {
        return false;
    }
    if parts[1..].iter().any(|p| p.starts_with('_')) {
        return false;
    }
    for end in (1..=parts.len()).rev() {
        let module = parts[..end].join(".");
        if t.channel_modules.contains(module.as_str()) {
            return end < parts.len();
        }
    }
    false
}

pub fn item_reads(language: Language, item: &PurityItem) -> ItemReads {
    if language == Language::TypeScript {
        return ItemReads::default();
    }
    let t = tables();
    if t.filesystem_reads.contains(item.key.as_str()) {
        let mut s = FxHashSet::default();
        s.insert("filesystem");
        return ItemReads {
            door: s.clone(),
            named: s,
        };
    }
    if t.sleep_calls.contains(item.key.as_str()) {
        let mut s = FxHashSet::default();
        s.insert("sleep");
        return ItemReads {
            door: s.clone(),
            named: s,
        };
    }
    if item.key.contains('#') {
        return ItemReads::default();
    }
    let mut reading = judged(&item.key);
    if reading.is_none()
        && let Some((head, _)) = item.key.split_once('.')
    {
        reading = judged(&format!("{head}.{}", item.key));
    }
    match reading {
        Some(r) if r.judgment.unless.is_none() => {
            let named: FxHashSet<&'static str> = r.judgment.kinds.iter().copied().collect();
            ItemReads {
                door: FxHashSet::default(),
                named,
            }
        }
        _ => ItemReads::default(),
    }
}
