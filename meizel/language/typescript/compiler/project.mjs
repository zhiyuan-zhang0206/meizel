// Each source resolves imports using the project that owns it.
import path from 'node:path';
import {workspace} from './workspace.mjs';

const configName = 'tsconfig.json';
const ignoredConfigDiagnostics = new Set([6053, 18002, 18003]); // Missing dependencies or empty inputs.

function cleanSpecifier(spec) {
  const start = spec.startsWith('#') ? 1 : 0;
  const end = spec.slice(start).search(/[?#]/);
  return end === -1 ? spec : spec.slice(0, start + end);
}

function aliasMatch(pattern, specifier) {
  const star = pattern.indexOf('*');
  if (star < 0) return pattern === specifier ? [Infinity, ''] : undefined;
  const prefix = pattern.slice(0, star);
  const suffix = pattern.slice(star + 1);
  if (specifier.length < prefix.length + suffix.length ||
    !specifier.startsWith(prefix) || !specifier.endsWith(suffix)) return undefined;
  return [prefix.length, specifier.slice(prefix.length, specifier.length - suffix.length)];
}

export function project(ts, input) {
  const root = path.resolve(input.root);
  const absolute = relative => path.resolve(root, relative);
  const relative = file => path.relative(root, file).split(path.sep).join('/');
  const tracked = new Set(input.files);
  const provided = new Map(Object.entries(input.sources).map(([file, text]) => [absolute(file), text]));
  const directories = new Set([root]);
  const inside = dir => dir === root || dir.startsWith(root + path.sep);
  for (const file of [...input.files, ...Object.keys(input.sources)]) {
    let directory = path.dirname(absolute(file));
    while (inside(directory) && !directories.has(directory)) {
      directories.add(directory);
      directory = path.dirname(directory);
    }
  }
  const {workspacePath, virtualDirectory, owns} = workspace(ts, root, input.files, input.config.package_dirs);
  const optionsCache = new Map();
  const projects = new Map();
  const extendedConfigCache = new Map();
  const resolutionCache = new Map();
  const defaults = {target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler, jsx: ts.JsxEmit.Preserve};
  const aliases = input.config.aliases.map(([pattern, target]) =>
    pattern.endsWith('/') ? [pattern + '*', target + '*'] : [pattern, target]);
  const host = {
    ...ts.sys,
    directoryExists: directory => {
      const physical = workspacePath(path.resolve(directory));
      return directories.has(physical) || virtualDirectory(directory) || ts.sys.directoryExists(physical);
    },
    fileExists: file => {
      const physical = workspacePath(path.resolve(file));
      return provided.has(physical) || tracked.has(relative(physical)) || ts.sys.fileExists(physical);
    },
    readFile: file => {
      const physical = workspacePath(path.resolve(file));
      return provided.get(physical) ?? ts.sys.readFile(physical);
    },
    realpath: file => ts.sys.realpath(workspacePath(file)),
  };
  function nearestConfig(file) {
    for (let dir = path.dirname(file); inside(dir); dir = path.dirname(dir)) {
      const candidate = path.join(dir, configName);
      if (host.fileExists(candidate)) return candidate;
      if (dir === root) break;
    }
    return undefined;
  }

  function readConfig(config) {
    if (!projects.has(config)) {
      const read = ts.readConfigFile(config, host.readFile);
      if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, '\n'));
      const parsed = ts.parseJsonConfigFileContent(read.config, host, path.dirname(config), {}, config, undefined, undefined, extendedConfigCache);
      const errors = parsed.errors.filter(error => !ignoredConfigDiagnostics.has(error.code));
      if (errors.length) throw new Error(`${relative(config)}: ${errors.map(error => ts.flattenDiagnosticMessageText(error.messageText, '\n')).join('; ')}`);
      projects.set(config, {
        options: {...defaults, ...parsed.options},
        sources: new Set(parsed.fileNames.map(file => path.resolve(file))),
        references: (parsed.projectReferences ?? []).map(reference => ts.resolveProjectReferencePath(reference)),
      });
    }
    return projects.get(config);
  }

  function owningProject(config, importer, visited) {
    if (visited.has(config) || !host.fileExists(config)) return undefined;
    visited.add(config);
    const project = readConfig(config);
    for (const reference of project.references) {
      const owner = owningProject(reference, importer, visited);
      if (owner) return owner;
    }
    return project.sources.has(importer) ? project : undefined;
  }

  function optionsFor(importer) {
    if (!optionsCache.has(importer)) {
      const config = nearestConfig(importer);
      const options = config
        ? (owningProject(config, importer, new Set()) ?? readConfig(config)).options
        : defaults;
      optionsCache.set(importer, options);
    }
    return optionsCache.get(importer);
  }

  function configuredAlias(specifier) {
    let best = -1, mapped;
    for (const [pattern, target] of aliases) {
      const match = aliasMatch(pattern, specifier);
      if (match && match[0] >= best) {
        best = match[0];
        mapped = absolute(target.replace('*', () => match[1]));
      }
    }
    return mapped;
  }

  function resolve(specifier, importer) {
    const clean = cleanSpecifier(specifier);
    const options = optionsFor(importer);
    let cache = resolutionCache.get(options);
    if (!cache) {
      cache = ts.createModuleResolutionCache(root, name => name, options);
      resolutionCache.set(options, cache);
    }
    const alias = configuredAlias(clean);
    const lookup = request => ts.resolveModuleName(request, importer, options, host, cache).resolvedModule;
    const module = (alias && lookup(alias)) || lookup(clean);
    if (module) return {...module, resolvedFileName: workspacePath(module.resolvedFileName)};
    // Non-code assets are still dependency facts, and cannot be compiler source files.
    if (clean.startsWith('.')) {
      const candidate = path.resolve(path.dirname(importer), clean);
      if (tracked.has(relative(candidate))) return {resolvedFileName: candidate, extension: ts.Extension.Js};
    }
    return undefined;
  }

  const programOptions = {...defaults, noEmit: true, noResolve: true, types: [], skipLibCheck: true};
  const compilerHost = ts.createCompilerHost(programOptions);
  compilerHost.fileExists = host.fileExists;
  compilerHost.directoryExists = host.directoryExists;
  compilerHost.readFile = host.readFile;
  compilerHost.getSourceFile = (file, version) => {
    const text = host.readFile(file);
    return text === undefined ? undefined : ts.createSourceFile(file, text, version, true);
  };
  compilerHost.resolveModuleNameLiterals = (literals, containingFile) => literals.map(literal => ({resolvedModule: resolve(literal.text, containingFile)}));
  const program = ts.createProgram([...provided.keys()], programOptions, compilerHost);
  const checker = program.getTypeChecker();
  function localSpecifier(spec, importer) {
    const clean = cleanSpecifier(spec);
    return clean.startsWith('.') || clean.startsWith('#') || owns(clean) ||
      configuredAlias(clean) !== undefined ||
      Object.keys(optionsFor(importer).paths ?? {}).some(pattern => aliasMatch(pattern, clean));
  }
  return {program, checker, tracked, absolute, relative, resolve, localSpecifier};
}
