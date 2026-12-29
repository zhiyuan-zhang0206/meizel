use rustc_hash::FxHashSet;

use crate::policy::Policy;
use crate::universe::Universe;

pub const DEFAULT_TS_IMPURE_CALLS: &[&str] = &[
    "child_process",
    "dgram",
    "dns",
    "dns/promises",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "net",
    "readline",
    "Date.now",
    "Math.random",
    "PerformanceObserver",
    "BroadcastChannel",
    "EventSource",
    "IntersectionObserver",
    "MutationObserver",
    "Notification",
    "ResizeObserver",
    "SharedWorker",
    "WebSocket",
    "Worker",
    "XMLHttpRequest",
    "alert",
    "cancelAnimationFrame",
    "clearInterval",
    "clearTimeout",
    "confirm",
    "console.debug",
    "console.error",
    "console.info",
    "console.log",
    "console.warn",
    "crypto.getRandomValues",
    "crypto.randomUUID",
    "document",
    "fetch",
    "history",
    "localStorage",
    "location",
    "navigator",
    "performance.now",
    "process.env",
    "prompt",
    "queueMicrotask",
    "requestAnimationFrame",
    "sessionStorage",
    "setInterval",
    "setTimeout",
    "window",
];

pub const DEFAULT_TS_IMPURE_HOOKS: &[&str] = &[
    "createContext",
    "useActionState",
    "useContext",
    "useDeferredValue",
    "useEffect",
    "useId",
    "useInfiniteQuery",
    "useInsertionEffect",
    "useLayoutEffect",
    "useMutation",
    "useOptimistic",
    "useQuery",
    "useQueryClient",
    "useReducer",
    "useRef",
    "useState",
    "useSuspenseQuery",
    "useSyncExternalStore",
    "useTransition",
];

pub const INLINED_ENV_PREFIX: &str = "NEXT_PUBLIC_";

#[derive(Debug, Clone)]
pub struct TsConfig {
    pub package_dirs: Vec<String>,
    pub scopes: Vec<String>,
    pub import_sources: Vec<String>,
    pub aliases: Vec<(String, String)>,
    pub extensions: Vec<String>,
    pub impure_calls: FxHashSet<String>,
    pub impure_hooks: FxHashSet<String>,
    pub max_public_symbols: usize,
    pub max_params: usize,
    pub max_attr_hops: usize,
    pub inlined_env_prefix: String,
    pub inlined_env_roots: Vec<String>,
}

fn policy_int(policy: &Policy, section: &str, default: usize) -> Result<usize, String> {
    let raw = policy.names("purity", section);
    if raw.is_empty() {
        return Ok(default);
    }
    if raw.len() != 1 || raw[0].is_empty() || !raw[0].bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "purity.{section} must contain one positive integer"
        ));
    }
    let val: usize = raw[0]
        .parse()
        .map_err(|_| format!("purity.{section} must contain one positive integer"))?;
    if val < 1 {
        return Err(format!(
            "purity.{section} must contain one positive integer"
        ));
    }
    Ok(val)
}

fn parse_aliases(entries: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::with_capacity(entries.len());
    for item in entries {
        let Some((prefix, target)) = item.split_once('=') else {
            return Err(format!(
                "invalid TypeScript alias {}: expected PREFIX=TARGET",
                crate::model::py_repr(item)
            ));
        };
        let prefix = prefix.trim();
        let target = target.trim();
        if prefix.is_empty()
            || target.is_empty()
            || prefix.matches('*').count() > 1
            || target.matches('*').count() > 1
        {
            return Err(format!(
                "invalid TypeScript alias {}: expected PREFIX=TARGET",
                crate::model::py_repr(item)
            ));
        }
        pairs.push((prefix.to_string(), target.to_string()));
    }
    Ok(pairs)
}

pub fn load_ts_config(policy: &Policy) -> Result<TsConfig, String> {
    let calls_raw = policy.names("typescript", "impure-calls");
    let impure_calls: FxHashSet<String> = if calls_raw.is_empty() {
        DEFAULT_TS_IMPURE_CALLS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        calls_raw.into_iter().collect()
    };
    let hooks_raw = policy.names("typescript", "impure-hooks");
    let impure_hooks: FxHashSet<String> = if hooks_raw.is_empty() {
        DEFAULT_TS_IMPURE_HOOKS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        hooks_raw.into_iter().collect()
    };
    let exts_raw = policy.names("typescript", "extensions");
    let extensions = if exts_raw.is_empty() {
        vec![
            ".ts".to_string(),
            ".tsx".to_string(),
            ".mts".to_string(),
            ".cts".to_string(),
        ]
    } else {
        exts_raw
    };
    let package_dirs = policy.names("typescript", "package-dir");
    let explicit_scopes = policy.names("typescript", "scopes");
    let scopes = if explicit_scopes.is_empty() {
        package_dirs
            .iter()
            .map(|path| {
                let scope = path
                    .strip_prefix("./")
                    .unwrap_or(path)
                    .trim_end_matches('/');
                if scope.is_empty() { "." } else { scope }.to_owned()
            })
            .collect()
    } else {
        explicit_scopes
    };
    let import_sources = policy
        .named
        .get(&("typescript".to_owned(), "import-sources".to_owned()))
        .cloned()
        .unwrap_or_else(|| scopes.clone());
    Ok(TsConfig {
        package_dirs,
        scopes,
        import_sources,
        aliases: parse_aliases(&policy.names("typescript", "aliases"))?,
        extensions,
        impure_calls,
        impure_hooks,
        max_public_symbols: policy_int(policy, "max-public-symbols", 6)?,
        max_params: policy_int(policy, "max-params", 6)?,
        max_attr_hops: policy_int(policy, "max-attr-hops", 3)?,
        inlined_env_prefix: INLINED_ENV_PREFIX.to_string(),
        inlined_env_roots: policy.names("typescript", "inlined-env-roots"),
    })
}

pub(crate) fn in_scope(path: &str, scope: &str) -> bool {
    scope == "." || crate::model::within(path, scope)
}

pub fn typescript_files(universe: &Universe, config: &TsConfig) -> Vec<String> {
    let active: Vec<&str> = config
        .scopes
        .iter()
        .chain(config.import_sources.iter())
        .map(|s| s.as_str())
        .collect();
    universe
        .files_sorted
        .iter()
        .filter(|p| {
            let is_ts_cand = (p.ends_with(".ts")
                || p.ends_with(".tsx")
                || p.ends_with(".mts")
                || p.ends_with(".cts"))
                && !p.ends_with(".d.ts")
                && !p.ends_with(".d.mts")
                && !p.ends_with(".d.cts");
            is_ts_cand
                && !crate::model::parent_of(p)
                    .split('/')
                    .any(|name| matches!(name, "node_modules" | ".next" | "dist" | ".builds"))
                && config.extensions.iter().any(|ext| p.ends_with(ext))
                && (active.is_empty() || active.iter().any(|a| in_scope(p, a)))
        })
        .cloned()
        .collect()
}

pub(crate) fn is_project(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .starts_with("tsconfig")
        && path.ends_with(".json")
}
