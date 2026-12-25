use std::collections::{BTreeMap, BTreeSet};

use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

pub const OS_KINDS: &[&str] = &[
    "environ",
    "clock",
    "monotonic",
    "home",
    "cwd",
    "platform",
    "pid",
    "random",
    "argv",
    "filesystem",
    "sleep",
];

pub fn covered_kinds(kind: &str) -> Vec<&'static str> {
    if kind == "clock" {
        vec!["clock", "monotonic"]
    } else if let Some(found) = OS_KINDS.iter().copied().find(|k| *k == kind) {
        vec![found]
    } else {
        vec![]
    }
}

pub fn expand_covered_kinds(kinds: &[String]) -> FxHashSet<String> {
    let mut out = FxHashSet::default();
    for k in kinds {
        out.insert(k.clone());
        if k == "clock" {
            out.insert("monotonic".to_string());
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FactKind {
    Import,
    Attribute,
    Fixture,
    Plugin,
    Patch,
    Load,
}

impl FactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FactKind::Import => "import",
            FactKind::Attribute => "attribute",
            FactKind::Fixture => "fixture",
            FactKind::Plugin => "plugin",
            FactKind::Patch => "patch",
            FactKind::Load => "load",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(clippy::enum_variant_names)]
pub enum Code {
    UndeclaredEdge,
    NotExported,
    PrivateModule,
    PrivateName,
    UnresolvedImport,
    Restricted,
    RestrictedTs,
    StaleLoad,
    StaleExternal,
    StaleDynamicAttrs,
    ManifestSyntax,
    ManifestKey,
    ManifestChild,
    ManifestDuplicate,
    ManifestSelfEdge,
    ManifestCycle,
    CycleEdge,
    ManifestExportPrivate,
    ManifestStaleEdge,
    ManifestRoles,
    ManifestDebt,
    PolicySyntax,
    UnlistedAllowance,
    DebtPaid,
    BareDebt,
    FirstPartyPatch,
    StdlibPatch,
    ThirdPartyPatch,
    EnvPatch,
    UnresolvedPatch,
    MissingPatchTarget,
    PatchRaisingFalse,
    TestSubclassOverride,
    TypeCast,
    AnyCollaborator,
    TypeChecking,
    AmbientRead,
    AmbientUnjudged,
    LegalReadRecorded,
    FakeEntropy,
    StaleRoot,
    StaleReader,
    StaleApproval,
    ApprovedBudget,
    ImpureEdge,
    ImpureCall,
    UnfrozenValue,
    UntypedExport,
    ImpureTestFixture,
    StaleExport,
    PassThroughFunction,
    NestedAttrWrite,
    NestedPatchTarget,
    DomainSubsetLeak,
    WideFanout,
    WideExports,
    WidePublicSurface,
    WideParams,
    DeepAttrChain,
    FakeTestOnlyIsland,
    DisconnectedIsland,
    BrokenCommentLink,
    CodeComment,
    CommentRatchetStale,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::UndeclaredEdge => "undeclared-edge",
            Code::NotExported => "not-exported",
            Code::PrivateModule => "private-module",
            Code::PrivateName => "private-name",
            Code::UnresolvedImport => "unresolved-import",
            Code::Restricted => "restricted-python",
            Code::RestrictedTs => "restricted-typescript",
            Code::StaleLoad => "stale-load",
            Code::StaleExternal => "stale-external",
            Code::StaleDynamicAttrs => "stale-dynamic-attrs",
            Code::ManifestSyntax => "manifest-syntax",
            Code::ManifestKey => "manifest-unknown-key",
            Code::ManifestChild => "manifest-unknown-child",
            Code::ManifestDuplicate => "manifest-duplicate",
            Code::ManifestSelfEdge => "manifest-self-edge",
            Code::ManifestCycle => "manifest-cycle",
            Code::CycleEdge => "cycle-edge",
            Code::ManifestExportPrivate => "manifest-export-private",
            Code::ManifestStaleEdge => "manifest-stale-edge",
            Code::ManifestRoles => "manifest-roles",
            Code::ManifestDebt => "manifest-debt",
            Code::PolicySyntax => "policy-syntax",
            Code::UnlistedAllowance => "unlisted-allowance",
            Code::DebtPaid => "debt-paid",
            Code::BareDebt => "bare-debt",
            Code::FirstPartyPatch => "first-party-patch",
            Code::StdlibPatch => "stdlib-patch",
            Code::ThirdPartyPatch => "third-party-patch",
            Code::EnvPatch => "env-patch",
            Code::UnresolvedPatch => "unresolved-patch",
            Code::MissingPatchTarget => "missing-patch-target",
            Code::PatchRaisingFalse => "patch-raising-false",
            Code::TestSubclassOverride => "test-subclass-override",
            Code::TypeCast => "type-cast",
            Code::AnyCollaborator => "any-collaborator",
            Code::TypeChecking => "type-checking",
            Code::AmbientRead => "ambient-read",
            Code::AmbientUnjudged => "ambient-unjudged",
            Code::LegalReadRecorded => "legal-read-recorded",
            Code::FakeEntropy => "fake-entropy",
            Code::StaleRoot => "stale-root",
            Code::StaleReader => "stale-reader",
            Code::StaleApproval => "stale-approval",
            Code::ApprovedBudget => "approved-budget",
            Code::ImpureEdge => "impure-edge",
            Code::ImpureCall => "impure-call",
            Code::UnfrozenValue => "unfrozen-value",
            Code::UntypedExport => "untyped-export",
            Code::ImpureTestFixture => "impure-test-fixture",
            Code::StaleExport => "stale-export",
            Code::PassThroughFunction => "pass-through-function",
            Code::NestedAttrWrite => "nested-attr-write",
            Code::NestedPatchTarget => "nested-patch-target",
            Code::DomainSubsetLeak => "domain-subset-leak",
            Code::WideFanout => "wide-fanout",
            Code::WideExports => "wide-exports",
            Code::WidePublicSurface => "wide-public-surface",
            Code::WideParams => "wide-params",
            Code::DeepAttrChain => "deep-attr-chain",
            Code::FakeTestOnlyIsland => "fake-test-only-island",
            Code::DisconnectedIsland => "disconnected-island",
            Code::BrokenCommentLink => "broken-comment-link",
            Code::CodeComment => "code-comment",
            Code::CommentRatchetStale => "comment-ratchet-stale",
        }
    }

    pub fn py_name(self) -> &'static str {
        match self {
            Code::UndeclaredEdge => "UNDECLARED_EDGE",
            Code::NotExported => "NOT_EXPORTED",
            Code::PrivateModule => "PRIVATE_MODULE",
            Code::PrivateName => "PRIVATE_NAME",
            Code::UnresolvedImport => "UNRESOLVED_IMPORT",
            Code::Restricted => "RESTRICTED",
            Code::RestrictedTs => "RESTRICTED_TS",
            Code::StaleLoad => "STALE_LOAD",
            Code::StaleExternal => "STALE_EXTERNAL",
            Code::StaleDynamicAttrs => "STALE_DYNAMIC_ATTRS",
            Code::ManifestSyntax => "MANIFEST_SYNTAX",
            Code::ManifestKey => "MANIFEST_KEY",
            Code::ManifestChild => "MANIFEST_CHILD",
            Code::ManifestDuplicate => "MANIFEST_DUPLICATE",
            Code::ManifestSelfEdge => "MANIFEST_SELF_EDGE",
            Code::ManifestCycle => "MANIFEST_CYCLE",
            Code::CycleEdge => "CYCLE_EDGE",
            Code::ManifestExportPrivate => "MANIFEST_EXPORT_PRIVATE",
            Code::ManifestStaleEdge => "MANIFEST_STALE_EDGE",
            Code::ManifestRoles => "MANIFEST_ROLES",
            Code::ManifestDebt => "MANIFEST_DEBT",
            Code::PolicySyntax => "POLICY_SYNTAX",
            Code::UnlistedAllowance => "UNLISTED_ALLOWANCE",
            Code::DebtPaid => "DEBT_PAID",
            Code::BareDebt => "BARE_DEBT",
            Code::FirstPartyPatch => "FIRST_PARTY_PATCH",
            Code::StdlibPatch => "STDLIB_PATCH",
            Code::ThirdPartyPatch => "THIRD_PARTY_PATCH",
            Code::EnvPatch => "ENV_PATCH",
            Code::UnresolvedPatch => "UNRESOLVED_PATCH",
            Code::MissingPatchTarget => "MISSING_PATCH_TARGET",
            Code::PatchRaisingFalse => "PATCH_RAISING_FALSE",
            Code::TestSubclassOverride => "TEST_SUBCLASS_OVERRIDE",
            Code::TypeCast => "TYPE_CAST",
            Code::AnyCollaborator => "ANY_COLLABORATOR",
            Code::TypeChecking => "TYPE_CHECKING",
            Code::AmbientRead => "AMBIENT_READ",
            Code::AmbientUnjudged => "AMBIENT_UNJUDGED",
            Code::LegalReadRecorded => "LEGAL_READ_RECORDED",
            Code::FakeEntropy => "FAKE_ENTROPY",
            Code::StaleRoot => "STALE_ROOT",
            Code::StaleReader => "STALE_READER",
            Code::StaleApproval => "STALE_APPROVAL",
            Code::ApprovedBudget => "APPROVED_BUDGET",
            Code::ImpureEdge => "IMPURE_EDGE",
            Code::ImpureCall => "IMPURE_CALL",
            Code::UnfrozenValue => "UNFROZEN_VALUE",
            Code::UntypedExport => "UNTYPED_EXPORT",
            Code::ImpureTestFixture => "IMPURE_TEST_FIXTURE",
            Code::StaleExport => "STALE_EXPORT",
            Code::PassThroughFunction => "PASSTHROUGH_FUNCTION",
            Code::NestedAttrWrite => "NESTED_ATTR_WRITE",
            Code::NestedPatchTarget => "NESTED_PATCH_TARGET",
            Code::DomainSubsetLeak => "DOMAIN_SUBSET_LEAK",
            Code::WideFanout => "WIDE_FANOUT",
            Code::WideExports => "WIDE_EXPORTS",
            Code::WidePublicSurface => "WIDE_PUBLIC_SURFACE",
            Code::WideParams => "WIDE_PARAMS",
            Code::DeepAttrChain => "DEEP_ATTR_CHAIN",
            Code::FakeTestOnlyIsland => "FAKE_TEST_ONLY_ISLAND",
            Code::DisconnectedIsland => "DISCONNECTED_ISLAND",
            Code::BrokenCommentLink => "BROKEN_COMMENT_LINK",
            Code::CodeComment => "CODE_COMMENT",
            Code::CommentRatchetStale => "COMMENT_RATCHET_STALE",
        }
    }

    pub fn is_purity(self) -> bool {
        PURITY_CODES.contains(&self)
    }

    pub fn is_edge(self) -> bool {
        matches!(
            self,
            Code::UndeclaredEdge
                | Code::NotExported
                | Code::PrivateModule
                | Code::PrivateName
                | Code::CycleEdge
        )
    }
}

impl Ord for Code {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for Code {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

pub const PURITY_CODES: &[Code] = &[
    Code::ImpureEdge,
    Code::ImpureCall,
    Code::UnfrozenValue,
    Code::UntypedExport,
    Code::ImpureTestFixture,
    Code::StaleExport,
    Code::PassThroughFunction,
    Code::NestedAttrWrite,
    Code::NestedPatchTarget,
    Code::DomainSubsetLeak,
    Code::WideFanout,
    Code::WideExports,
    Code::WidePublicSurface,
    Code::WideParams,
    Code::DeepAttrChain,
];

pub const DEBTABLE_CODES: &[Code] = &[
    Code::UndeclaredEdge,
    Code::NotExported,
    Code::PrivateModule,
    Code::PrivateName,
    Code::CycleEdge,
    Code::Restricted,
    Code::RestrictedTs,
    Code::TypeCast,
    Code::AnyCollaborator,
    Code::FirstPartyPatch,
    Code::StdlibPatch,
    Code::ThirdPartyPatch,
    Code::EnvPatch,
    Code::UnresolvedPatch,
    Code::PatchRaisingFalse,
    Code::TestSubclassOverride,
    Code::ImpureEdge,
    Code::ImpureCall,
    Code::UnfrozenValue,
    Code::UntypedExport,
    Code::ImpureTestFixture,
    Code::StaleExport,
    Code::PassThroughFunction,
    Code::NestedAttrWrite,
    Code::NestedPatchTarget,
    Code::DomainSubsetLeak,
    Code::WideFanout,
    Code::WideExports,
    Code::WidePublicSurface,
    Code::WideParams,
    Code::DeepAttrChain,
    Code::AmbientRead,
    Code::FakeEntropy,
];

pub const EXTERNAL_FORMS: &[&str] = &[
    // Python
    "importlib.import_module",
    "runpy.run_module",
    "runpy.run_path",
    "importlib.util.spec_from_file_location",
    "__import__",
    "exec of source text",
    "compile of source text",
    // TypeScript
    "import()",
    "require()",
    "eval of source text",
    "Function constructor",
];

pub const DYNAMIC_ATTR_FORMS: &[&str] = &[
    // Python
    "dynamic attribute name",
    "module __getattr__",
    "class __getattr__",
    // TypeScript
    "dynamic global key",
];

pub const DOOR_FILES: &[&str] = &[
    "__init__.py",
    "index.ts",
    "index.tsx",
    "index.mts",
    "index.cts",
];

pub const SOURCE_EXTENSIONS: &[&str] = &[".py", ".ts", ".tsx", ".mts", ".cts"];

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fact {
    pub src: String,
    pub dst: String,
    pub line: usize,
    pub kind: FactKind,
    pub names: Vec<String>,
    pub detail: String,
}

impl Fact {
    pub fn edge(&self) -> String {
        format!("{} -> {}", self.src, self.dst)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restricted {
    pub line: usize,
    pub form: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    pub line: usize,
    pub form: String,
    pub target: String,
    pub code: Code,
    pub imported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeCastSite {
    pub line: usize,
    pub column: usize,
    pub qualname: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyCollaboratorSite {
    pub line: usize,
    pub column: usize,
    pub qualname: String,
    pub slot: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Acquisition {
    pub line: usize,
    pub kind: String,
    pub target: String,
}

#[derive(Debug, Clone, Default)]
pub struct ItemReads {
    pub door: FxHashSet<&'static str>,
    pub named: FxHashSet<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Unless {
    pub parameter: String,
    pub position: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct Sources {
    pub names: FxHashMap<String, String>,
    pub calls: FxHashMap<String, String>,
    pub uses: FxHashSet<String>,
    pub unless: FxHashMap<String, Unless>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntropySite {
    pub line: usize,
    pub what: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurityItem {
    pub line: usize,
    pub code: Code,
    pub key: String,
    pub message: String,
    pub hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumSubsetUse {
    pub line: usize,
    pub cls_name: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub line: usize,
    pub code: Code,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DebtKey {
    pub owner: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub path: String,
    pub line: usize,
    pub code: Code,
    pub message: String,
    pub hints: Vec<String>,
    pub debt: Option<DebtKey>,
}

impl Diagnostic {
    pub fn plain(
        path: impl Into<String>,
        line: usize,
        code: Code,
        message: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            line,
            code,
            message: message.into(),
            hints: Vec::new(),
            debt: None,
        }
    }

    pub fn with_hints(
        path: impl Into<String>,
        line: usize,
        code: Code,
        message: impl Into<String>,
        hints: Vec<String>,
    ) -> Self {
        Self {
            path: path.into(),
            line,
            code,
            message: message.into(),
            hints,
            debt: None,
        }
    }

    pub fn render(&self) -> String {
        let head = format!(
            "{}:{}: [{}] {}",
            self.path,
            self.line,
            self.code.as_str(),
            self.message
        );
        if self.hints.is_empty() {
            head
        } else {
            let mut out = head;
            for h in &self.hints {
                out.push_str("\n    ");
                out.push_str(h);
            }
            out
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureRequest {
    pub name: String,
    pub line: usize,
    pub skip_self: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureFunction {
    pub name: String,
    pub line: usize,
    pub registered: Option<String>,
    pub end_line: usize,
    pub is_async: bool,
    pub requests: Vec<String>,
    pub imported_modules: Vec<String>,
    pub callees: Vec<String>,
    pub local_calls: Vec<String>,
    pub names_loaded: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FixtureState {
    pub defs: BTreeSet<String>,
    pub requests: Vec<FixtureRequest>,
    pub plugins: Vec<(String, usize)>,
    pub functions: Vec<FixtureFunction>,
    pub helpers: Vec<FixtureFunction>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PythonExtra {
    pub fixtures: FixtureState,
    pub imported: BTreeSet<String>,
    pub entropy: Vec<EntropySite>,
    pub type_checking: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    Python,
    TypeScript,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScan {
    pub path: String,
    pub language: Language,
    pub facts: Vec<Fact>,
    pub restricted: Vec<Restricted>,
    pub patches: Vec<Patch>,
    pub problems: Vec<Problem>,
    pub purity: Vec<PurityItem>,
    pub enum_subsets: Vec<EnumSubsetUse>,
    pub ambient: Vec<Acquisition>,
    pub type_casts: Vec<TypeCastSite>,
    pub any_collaborators: Vec<AnyCollaboratorSite>,
    pub injected: Vec<String>,
    pub python: Option<PythonExtra>,
}

impl FileScan {
    pub fn empty(path: String, language: Language) -> Self {
        Self {
            path,
            language,
            facts: Vec::new(),
            restricted: Vec::new(),
            patches: Vec::new(),
            problems: Vec::new(),
            purity: Vec::new(),
            enum_subsets: Vec::new(),
            ambient: Vec::new(),
            type_casts: Vec::new(),
            any_collaborators: Vec::new(),
            injected: Vec::new(),
            python: None,
        }
    }
}

pub fn parent_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

pub fn basename(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((_, name)) => name,
        None => path,
    }
}

pub fn first_component(path: &str) -> &str {
    match path.split_once('/') {
        Some((head, _)) => head,
        None => path,
    }
}

pub fn within(path: &str, prefix: &str) -> bool {
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.as_bytes()[prefix.len()] == b'/')
}

pub fn is_test_path(rel_path: &str) -> bool {
    rel_path.starts_with("test/")
        || rel_path.starts_with("tests/")
        || rel_path.contains("/test/")
        || rel_path.contains("/tests/")
}

pub fn is_test_file(path: &str) -> bool {
    let name = basename(path);
    if name.ends_with(".ts")
        || name.ends_with(".tsx")
        || name.ends_with(".mts")
        || name.ends_with(".cts")
    {
        if name.ends_with(".test.ts")
            || name.ends_with(".test.tsx")
            || name.ends_with(".spec.ts")
            || name.ends_with(".spec.tsx")
            || name.ends_with("-test-mock.ts")
            || name.ends_with("-test-mock.tsx")
            || name.ends_with(".test.mts")
            || name.ends_with(".test.cts")
            || name.ends_with(".spec.mts")
            || name.ends_with(".spec.cts")
            || name.ends_with("-test-mock.mts")
            || name.ends_with("-test-mock.cts")
        {
            return true;
        }
        if let Some((dir, _)) = path.rsplit_once('/') {
            return dir
                .split('/')
                .any(|seg| seg == "tests" || seg == "test-support");
        }
        return false;
    }
    name == "conftest.py" || name.starts_with("test_") || name.ends_with("_test.py")
}

pub fn is_private_module(child: &str) -> bool {
    if !child.starts_with('_') {
        return false;
    }
    // Python protocol name: __\w+__(\.py)?
    !is_py_protocol_name(child)
}

pub fn is_py_protocol_name(child: &str) -> bool {
    let stem = child.strip_suffix(".py").unwrap_or(child);
    stem.len() >= 5
        && stem.starts_with("__")
        && stem.ends_with("__")
        && stem[2..stem.len() - 2]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn py_repr(s: &str) -> String {
    let has_single = s.contains('\'');
    let has_double = s.contains('"');
    if has_single && !has_double {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ => out.push(ch),
            }
        }
        out.push('"');
        out
    } else {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('\'');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ => out.push(ch),
            }
        }
        out.push('\'');
        out
    }
}

pub fn ts_restricted_hint(form: &str, manifest: &str) -> String {
    match form {
        "import()" => format!(
            "write the specifier as a string literal; a file that only loads declares its directories under [loads] in {manifest}; a file that runs code from outside the repository declares it under [external] with a reason"
        ),
        "require()" => format!(
            "write the specifier as a string literal; a file that only loads declares its directories under [loads] in {manifest}; a file that runs code from outside the repository declares it under [external] with a reason"
        ),
        "eval of source text" | "Function constructor" => {
            "pass the data, not code; a file that runs code from outside the repository declares it under [external] with a reason".to_string()
        }
        "dynamic global key" => {
            "name the key (a literal, or a union of literals); a file that owns a global name only the run knows declares it under [dynamic-attrs] with a reason".to_string()
        }
        "export *" => "name what is re-exported: `export { a, b } from ...`".to_string(),
        "declare global" | "declare module" => {
            "move the declaration into a `.d.ts` declaration file".to_string()
        }
        "runtime rewrite of import" => {
            "inject the collaborator instead of rewriting an object an import bound".to_string()
        }
        _ => String::new(),
    }
}

pub fn py_restricted_hint(manifest: &str) -> String {
    format!(
        "use a static import, and inject a collaborator instead of patching it; a file that genuinely owns a dynamic load declares it under [loads] in {manifest}; a file that runs code from outside the repository declares it under [external] with a reason; a file that owns an attribute name only the run knows declares it under [dynamic-attrs] with a reason"
    )
}

pub fn format_py_list(items: &[&str]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&py_repr(s));
    }
    out.push(']');
    out
}

pub fn _unused_btreemap_marker(_: BTreeMap<String, String>) {}
