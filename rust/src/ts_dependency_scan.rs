// The impact producer keeps the same parser, workspace mapping and module resolver as lint.
use super::*;
use oxc_ast::AstKind;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::sync::LazyLock;

use crate::model::parent_of;

use crate::policy::Policy;
use crate::ts_config::is_project;
use crate::ts_config::load_ts_config;
use crate::universe::path_glob;

#[path = "ts_test_discovery.rs"]
mod ts_test_discovery;
#[path = "ts_test_facts.rs"]
mod ts_test_facts;
pub(crate) use ts_test_discovery::discover_typescript_tests;
use ts_test_facts::SourceTestFacts;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModuleImport {
    pub specifier: String,
    pub targets: BTreeSet<String>,
    pub local: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceDependencies {
    pub imports: Vec<ModuleImport>,
    pub config: Option<String>,
    pub dynamic: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompilerProject {
    pub sources: Vec<String>,
    pub references: Vec<String>,
    pub inputs: Vec<String>,
    pub aliases: Vec<(String, Vec<String>)>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TypeScriptDependencies {
    pub sources: BTreeMap<String, SourceDependencies>,
    pub projects: BTreeMap<String, CompilerProject>,
    #[serde(deserialize_with = "read_problems")]
    pub problems: Vec<(String, &'static str)>,
    pub runner_facts: BTreeMap<String, SourceTestFacts>,
}

fn read_problems<'de, D: Deserializer<'de>>(
    decoder: D,
) -> Result<Vec<(String, &'static str)>, D::Error> {
    Vec::<(String, String)>::deserialize(decoder)?
        .into_iter()
        .map(|(path, code)| {
            let code = match code.as_str() {
                "invalid-tsconfig" => "invalid-tsconfig",
                "invalid-typescript-source" => "invalid-typescript-source",
                "typescript-scanner-unavailable" => "typescript-scanner-unavailable",
                _ => return Err(de::Error::custom("unknown cached TypeScript diagnostic")),
            };
            Ok((path, code))
        })
        .collect()
}

fn project_patterns(patterns: &[PathBuf]) -> Vec<Regex> {
    patterns
        .iter()
        .filter_map(|pattern| {
            let mut text = pattern.to_string_lossy().into_owned();
            if !text.contains(['?', '*']) && pattern.extension().is_none() {
                text.push_str("/**");
            }
            path_glob(&text).ok()
        })
        .collect()
}

fn project_sources(config: &oxc_resolver::TsConfig, root: &Path, paths: &[String]) -> Vec<String> {
    let default_include = vec![config.directory().join("**/*")];
    let includes = if config.files.is_some() && config.include.is_none() {
        Vec::new()
    } else {
        project_patterns(config.include.as_ref().unwrap_or(&default_include))
    };
    let defaults = [
        config.compiler_options.out_dir.as_ref(),
        config.compiler_options.declaration_dir.as_ref(),
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    let excludes = project_patterns(config.exclude.as_ref().unwrap_or(&defaults));
    paths
        .iter()
        .filter(|path| {
            let absolute = root.join(path);
            if config
                .files
                .as_ref()
                .is_some_and(|files| files.contains(&absolute))
            {
                return true;
            }
            if [".js", ".jsx", ".mjs", ".cjs"]
                .iter()
                .any(|ext| path.ends_with(ext))
                && !config
                    .compiler_options
                    .allow_js
                    .or(config.compiler_options.check_js)
                    .unwrap_or(false)
            {
                return false;
            }
            let name = absolute.to_string_lossy();
            includes.iter().any(|pattern| pattern.is_match(&name))
                && !excludes.iter().any(|pattern| pattern.is_match(&name))
        })
        .cloned()
        .collect()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSourceFacts {
    imports: BTreeSet<String>,
    asset_urls: BTreeSet<String>,
    dynamic: bool,
    runner_facts: Option<SourceTestFacts>,
}

pub(crate) type RawSources = Vec<(String, Option<RawSourceFacts>)>;

pub(crate) fn scan_dependencies(
    universe: &Universe,
    paths: &[String],
    policy: &Policy,
    include_tests: bool,
    raw_sources: Option<RawSources>,
) -> TypeScriptDependencies {
    let mut result = TypeScriptDependencies::default();
    let Ok(config) = load_ts_config(policy) else {
        result
            .problems
            .push((".".into(), "typescript-scanner-unavailable"));
        return result;
    };
    let mut resolver = TsResolverCtx::new(universe, &config);
    resolver.snapshot = true;
    resolver.workspace = resolver.workspace.within_snapshot(universe);
    for path in universe.files_sorted.iter().filter(|path| is_project(path)) {
        let absolute = universe.root.join(path);
        let project_resolver =
            resolver.build_resolver(Some(absolute.clone()), ModuleConditions::Types);
        let Ok(project) = project_resolver.resolve_tsconfig(&absolute) else {
            result.problems.push((path.clone(), "invalid-tsconfig"));
            continue;
        };
        if !project.diagnostics().is_empty() {
            result.problems.push((path.clone(), "invalid-tsconfig"));
            continue;
        }
        let sources = project_sources(&project, &universe.root, paths);
        let references = project
            .references
            .iter()
            .filter_map(|reference| {
                let path = project.directory().join(&reference.path);
                let config = if path.extension().is_none() {
                    path.join("tsconfig.json")
                } else {
                    path
                };
                resolver.relative(&normalize_join(
                    &resolver.root,
                    config.strip_prefix(&resolver.root).ok()?.to_str()?,
                ))
            })
            .collect::<Vec<_>>();
        if references.len() != project.references.len()
            || references
                .iter()
                .any(|reference| !universe.files.contains(reference))
        {
            result.problems.push((path.clone(), "invalid-tsconfig"));
            continue;
        }
        let inputs = project
            .extended_paths()
            .iter()
            .filter_map(|p| resolver.relative(p))
            .collect();
        let aliases = project
            .compiler_options
            .paths
            .iter()
            .flat_map(|paths| {
                paths.iter().map(|(pattern, paths)| {
                    let targets = paths
                        .iter()
                        .map(|target| {
                            resolver
                                .relative(target)
                                .unwrap_or_else(|| target.to_string_lossy().into_owned())
                        })
                        .collect();
                    (pattern.clone(), targets)
                })
            })
            .collect();
        result.projects.insert(
            path.clone(),
            CompilerProject {
                sources,
                references,
                inputs,
                aliases,
            },
        );
    }
    // Numbered configs can stand alone or be selected by a solution config's references.
    for (path, project) in &result.projects {
        for src in &project.sources {
            resolver
                .project_owners
                .entry(src.clone())
                .or_default()
                .push(universe.root.join(path));
        }
    }
    for owners in resolver.project_owners.values_mut() {
        owners.sort_by_key(|path| {
            std::cmp::Reverse(path.parent().map_or(0, |parent| parent.as_os_str().len()))
        });
    }

    let parsed = raw_sources.unwrap_or_else(|| {
        paths
            .par_iter()
            .map(|path| {
                let facts = universe
                    .load_text(path)
                    .ok()
                    .and_then(|text| scan_source(path, &text, include_tests));
                (path.clone(), facts)
            })
            .collect()
    });
    let parsed: Vec<_> = parsed
        .into_par_iter()
        .map(|(path, facts)| {
            let resolved = facts.and_then(|facts| resolve_source(&path, facts, &resolver));
            (path, resolved)
        })
        .collect();
    for (path, source) in parsed {
        if let Some((source, runner_facts)) = source {
            result.sources.insert(path.clone(), source);
            if let Some(runner_facts) = runner_facts {
                result.runner_facts.insert(path.clone(), runner_facts);
            }
        } else {
            result
                .problems
                .push((path.clone(), "invalid-typescript-source"));
        }
    }
    result
}

fn literal<'a>(expr: &'a Expression<'_>) -> Option<&'a str> {
    match expr {
        Expression::StringLiteral(value) => Some(value.value.as_str()),
        Expression::TemplateLiteral(value) if value.expressions.is_empty() => value
            .quasis
            .first()?
            .value
            .cooked
            .as_ref()
            .map(|text| text.as_str()),
        _ => None,
    }
}

fn call_argument<'a>(call: &'a CallExpression<'_>) -> Option<&'a Expression<'a>> {
    call.arguments.first()?.as_expression()
}

fn collect_call(
    call: &CallExpression<'_>,
    scoping: &Scoping,
    vitest: &FxHashSet<SymbolId>,
    specifiers: &mut BTreeSet<String>,
    dynamic: &mut bool,
) {
    let symbol = |id: &IdentifierReference<'_>| {
        id.reference_id
            .get()
            .and_then(|id| scoping.get_reference(id).symbol_id())
    };
    let dependency = match &call.callee {
        Expression::Identifier(id) if id.name == "require" && symbol(id).is_none() => {
            call_argument(call)
        }
        Expression::StaticMemberExpression(member) => match &member.object {
            Expression::MetaProperty(meta)
                if meta.meta.name == "import"
                    && matches!(member.property.name.as_str(), "glob" | "globEager") =>
            {
                *dynamic = true;
                return;
            }
            Expression::Identifier(id)
                if symbol(id).map_or(matches!(id.name.as_str(), "vi" | "vitest"), |sym| {
                    vitest.contains(&sym)
                }) && matches!(
                    member.property.name.as_str(),
                    "mock" | "doMock" | "unmock" | "doUnmock" | "importActual" | "importMock"
                ) =>
            {
                if matches!(call_argument(call), Some(Expression::ImportExpression(_))) {
                    return;
                }
                call_argument(call)
            }
            _ => return,
        },
        _ => return,
    };
    record_literal(dependency, specifiers, dynamic);
}

fn record_literal(
    expr: Option<&Expression<'_>>,
    specifiers: &mut BTreeSet<String>,
    dynamic: &mut bool,
) {
    if let Some(specifier) = expr.and_then(literal) {
        specifiers.insert(specifier.to_owned());
    } else {
        *dynamic = true;
    }
}

fn collect_asset_url(
    url: &NewExpression<'_>,
    scoping: &Scoping,
    imports: &mut BTreeSet<String>,
    dynamic: &mut bool,
) {
    let Expression::Identifier(callee) = &url.callee else {
        return;
    };
    if callee.name != "URL"
        || callee
            .reference_id
            .get()
            .is_some_and(|id| scoping.get_reference(id).symbol_id().is_some())
    {
        return;
    }
    let Some(Expression::StaticMemberExpression(base)) =
        url.arguments.get(1).and_then(Argument::as_expression)
    else {
        return;
    };
    if base.property.name != "url"
        || !matches!(&base.object, Expression::MetaProperty(meta) if meta.meta.name == "import")
    {
        return;
    }
    if let Some(spec) = url
        .arguments
        .first()
        .and_then(Argument::as_expression)
        .and_then(literal)
    {
        if !spec.starts_with("//") && !spec.split('/').next().unwrap_or("").contains(':') {
            imports.insert(if spec.starts_with(['.', '/']) {
                spec.to_owned()
            } else {
                format!("./{spec}")
            });
        }
    } else {
        *dynamic = true;
    }
}

static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*///\s*<reference\s+(path|types)\s*=\s*["']([^"']+)["']"#)
        .expect("reference pattern")
});

pub(crate) fn scan_source(path: &str, source: &str, include_tests: bool) -> Option<RawSourceFacts> {
    let alloc = Allocator::default();
    let language = SourceType::from_path(path).ok()?;
    let parsed = Parser::new(&alloc, source, language).parse();
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    let semantic = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program)
        .semantic;
    let mut imports = BTreeSet::new();
    let mut asset_urls = BTreeSet::new();
    let mut vitest = FxHashSet::default();
    for stmt in &parsed.program.body {
        if let Statement::ImportDeclaration(import) = stmt
            && import.source.value == "vitest"
            && let Some(bindings) = &import.specifiers
        {
            for binding in bindings {
                if let ImportDeclarationSpecifier::ImportSpecifier(spec) = binding
                    && matches!(spec.imported.name().as_str(), "vi" | "vitest")
                    && let Some(symbol) = spec.local.symbol_id.get()
                {
                    vitest.insert(symbol);
                }
            }
        }
    }
    let mut dynamic = false;
    for node in semantic.nodes().iter() {
        let specifier = match node.kind() {
            AstKind::ImportDeclaration(import) => Some(import.source.value.as_str()),
            AstKind::ExportNamedDeclaration(export) => {
                export.source.as_ref().map(|source| source.value.as_str())
            }
            AstKind::ExportAllDeclaration(export) => Some(export.source.value.as_str()),
            AstKind::TSExternalModuleReference(import) => Some(import.expression.value.as_str()),
            AstKind::TSImportType(import) => Some(import.source.value.as_str()),
            AstKind::ImportExpression(import) => {
                record_literal(Some(&import.source), &mut imports, &mut dynamic);
                None
            }
            AstKind::CallExpression(call) => {
                collect_call(
                    call,
                    semantic.scoping(),
                    &vitest,
                    &mut imports,
                    &mut dynamic,
                );
                None
            }
            AstKind::NewExpression(url) => {
                collect_asset_url(url, semantic.scoping(), &mut asset_urls, &mut dynamic);
                None
            }
            _ => None,
        };
        if let Some(specifier) = specifier {
            imports.insert(specifier.to_owned());
        }
    }
    for comment in &parsed.program.comments {
        let text = &source[comment.span.start as usize..comment.span.end as usize];
        if let Some(parts) = REFERENCE.captures(text) {
            let target = &parts[2];
            let spec = if &parts[1] == "types" {
                let name = target
                    .strip_prefix('@')
                    .map(|name| name.replacen('/', "__", 1))
                    .unwrap_or_else(|| target.to_owned());
                format!("@types/{name}")
            } else if !target.starts_with('.') {
                format!("./{target}")
            } else {
                target.to_owned()
            };
            imports.insert(spec);
        }
    }
    let runner_facts =
        include_tests.then(|| ts_test_facts::scan_test_facts(&parsed.program, &semantic));
    Some(RawSourceFacts {
        imports,
        asset_urls,
        dynamic,
        runner_facts,
    })
}

fn resolve_source(
    path: &str,
    facts: RawSourceFacts,
    resolver: &TsResolverCtx<'_>,
) -> Option<(SourceDependencies, Option<SourceTestFacts>)> {
    let RawSourceFacts {
        mut imports,
        asset_urls,
        dynamic,
        runner_facts,
    } = facts;
    let absolute = resolver.root.join(path);
    let project_owners = resolver.project_owners.get(path).into_iter().flatten();
    let type_resolvers: Vec<_> =
        std::iter::once(resolver.resolver_for(&absolute, ModuleConditions::Types))
            .chain(project_owners.clone().map(|config| {
                resolver.resolver_for_config(Some(config.clone()), ModuleConditions::Types)
            }))
            .collect();
    let mut directories = Vec::new();
    for specifier in asset_urls {
        let clean = clean_specifier(&specifier);
        let is_directory = resolver
            .relative(&normalize_join(absolute.parent()?, clean))
            .is_some_and(|path| clean.ends_with('/') || resolver.universe.dirs.contains(&path));
        if !is_directory {
            imports.insert(specifier);
        } else if !imports.contains(&specifier) {
            directories.push(ModuleImport {
                specifier,
                targets: BTreeSet::new(),
                local: false,
            });
        }
    }
    let imports: Vec<_> = imports
        .into_iter()
        .map(|specifier| {
            let clean = clean_specifier(&specifier);
            let mut targets: BTreeSet<_> = type_resolvers
                .iter()
                .filter_map(|view| resolver.resolve_module(&specifier, &absolute, view))
                .filter(|target| resolver.universe.files.contains(target))
                .collect();
            if !clean.starts_with(['.', '/']) {
                for condition in [ModuleConditions::Import, ModuleConditions::Require] {
                    for view in std::iter::once(resolver.resolver_for(&absolute, condition)).chain(
                        project_owners.clone().map(|config| {
                            resolver.resolver_for_config(Some(config.clone()), condition)
                        }),
                    ) {
                        if let Some(target) = resolver.resolve_module(&specifier, &absolute, &view)
                            && resolver.universe.files.contains(&target)
                        {
                            targets.insert(target);
                        }
                    }
                }
            } else if !clean.starts_with('/')
                && let Some(target) =
                    resolver.relative(&normalize_join(&resolver.root.join(parent_of(path)), clean))
                && resolver.universe.files.contains(&target)
            {
                targets.insert(target);
            }
            let local = resolver.local_specifier(&specifier, path)
                || type_resolvers
                    .iter()
                    .any(|view| resolver.config_local_specifier(view, &absolute, clean));
            ModuleImport {
                specifier,
                targets,
                local,
            }
        })
        .chain(directories)
        .collect();
    let config = resolver
        .resolver_for(&absolute, ModuleConditions::Types)
        .find_tsconfig(&absolute)
        .ok()
        .flatten()
        .and_then(|project| resolver.relative(project.path()));
    let runner_facts = runner_facts.map(|mut facts| {
        if facts.source_inputs.iter().any(|value| {
            resolver
                .relative(&normalize_join(&resolver.root.join(parent_of(path)), value))
                .is_none_or(|target| !resolver.universe.files.contains(&target))
        }) {
            facts
                .opaque_inputs
                .push("typescript-unavailable-file-input");
        }
        facts.opaque_inputs.sort_unstable();
        facts
    });
    Some((
        SourceDependencies {
            imports,
            config,
            dynamic,
        },
        runner_facts,
    ))
}
