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
  const scanDependencies = input.dependencies === true;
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
  const {workspacePath, virtualDirectory, owns, externalPath, externalConfig} =
    workspace(ts, root, input.files, input.config.package_dirs, scanDependencies);
  const optionsCache = new Map();
  const projects = new Map();
  const extendedConfigCache = new Map();
  const resolutionCache = new Map();
  const defaults = {target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler, jsx: ts.JsxEmit.Preserve};
  const aliases = input.config.aliases.map(([pattern, target]) =>
    pattern.endsWith('/') ? [pattern + '*', target + '*'] : [pattern, target]);
  // Restrict repository inputs to the snapshot admitted by the command.
  const readable = file => !scanDependencies ||
    tracked.has(relative(file)) || provided.has(file);
  const host = {
    ...ts.sys,
    directoryExists: directory => {
      const physical = workspacePath(path.resolve(directory));
      return directories.has(physical) || virtualDirectory(directory) || (!scanDependencies && ts.sys.directoryExists(physical));
    },
    fileExists: file => {
      const physical = workspacePath(path.resolve(file));
      return provided.has(physical) || tracked.has(relative(physical)) || (readable(physical) && ts.sys.fileExists(physical));
    },
    readFile: file => {
      const physical = workspacePath(path.resolve(file));
      return provided.get(physical) ?? (readable(physical) ? ts.sys.readFile(physical) : undefined);
    },
    realpath: file => scanDependencies ? workspacePath(file) : ts.sys.realpath(workspacePath(file)),
    ...(scanDependencies ? {
      readDirectory: (dir, extensions, excludes, includes, depth) => ts.matchFiles(
        dir, extensions, excludes, includes, ts.sys.useCaseSensitiveFileNames, root, depth,
        directory => entries.get(directory) ?? {files: [], directories: []},
        file => file,
      ),
    } : {}),
  };
  const entries = new Map();
  function directoryEntries(dir) {
    if (!entries.has(dir)) entries.set(dir, {files: [], directories: []});
    return entries.get(dir);
  }
  if (scanDependencies) {
    for (const file of input.files) directoryEntries(path.dirname(absolute(file))).files.push(path.basename(file));
    for (const dir of directories) if (dir !== root) directoryEntries(path.dirname(dir)).directories.push(path.basename(dir));
  }
  const projectErrors = new Set();
  const projectFiles = input.files.filter(file => /^tsconfig.*\.json$/.test(path.basename(file)));
  const validProjects = new Map();
  const readProject = config => {
    try {
      const parsed = readConfig(absolute(config));
      const references = parsed.references.map(relative);
      if (references.some(ref => !tracked.has(ref))) throw new Error('missing project reference');
      const base = parsed.options.baseUrl ?? parsed.options.pathsBasePath ?? path.dirname(absolute(config));
      const aliases = Object.entries(parsed.options.paths ?? {}).map(([pattern, targets]) =>
        [pattern, targets.map(target => relative(path.resolve(base, target)))]);
      validProjects.set(config, {sources: [...parsed.sources].map(relative).filter(file => tracked.has(file)), references, inputs: parsed.inputs, aliases});
    } catch {
      projectErrors.add(config);
    }
  };
  const alternateOwners = new Map();
  if (scanDependencies) {
    for (const config of projectFiles) readProject(config);
    for (const [config, parsed] of validProjects) for (const source of parsed.sources) {
      if (!alternateOwners.has(source)) alternateOwners.set(source, []);
      alternateOwners.get(source).push(absolute(config));
    }
  }
  function nearestConfig(file) {
    for (let dir = path.dirname(file); inside(dir); dir = path.dirname(dir)) {
      const candidate = path.join(dir, configName);
      if (host.fileExists(candidate)) return candidate;
      if (dir === root) break;
    }
    return undefined;
  }

  function configText(file) {
    const text = host.readFile(file);
    if (!scanDependencies || !text?.includes('extends') || path.basename(file) === 'package.json') return text;
    const parsed = ts.parseConfigFileTextToJson(file, text);
    const inherited = parsed.config?.extends;
    if (parsed.error || !inherited) return text;
    const entries = Array.isArray(inherited) ? inherited : [inherited];
    // The npm lock is a graph input. Keep this repository's explicit options and its local
    // extends chain available even when the external configuration is not in the snapshot.
    const local = entries.filter(entry => typeof entry !== 'string' || !externalConfig(entry, file));
    if (local.length === entries.length) return text;
    if (local.length) parsed.config.extends = local;
    else delete parsed.config.extends;
    return JSON.stringify(parsed.config);
  }

  function readConfig(config) {
    if (!projects.has(config)) {
      const read = ts.readConfigFile(config, configText);
      if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, '\n'));
      const inputs = new Set();
      const configHost = scanDependencies ? {...host, readFile: file => {
        const input = relative(workspacePath(file));
        if (tracked.has(input)) inputs.add(input);
        return configText(file);
      }} : host;
      const parsed = ts.parseJsonConfigFileContent(read.config, configHost, path.dirname(config), {}, config, undefined, undefined, scanDependencies ? new Map() : extendedConfigCache);
      const errors = parsed.errors.filter(error => scanDependencies
        ? ![18002, 18003].includes(error.code)
        : !ignoredConfigDiagnostics.has(error.code));
      if (errors.length) throw new Error(`${relative(config)}: ${errors.map(error => ts.flattenDiagnosticMessageText(error.messageText, '\n')).join('; ')}`);
      projects.set(config, {
        options: {...defaults, ...parsed.options},
        inputs: [...inputs],
        sources: new Set(parsed.fileNames.map(file => path.resolve(file))),
        references: (parsed.projectReferences ?? []).map(reference => ts.resolveProjectReferencePath(reference)),
      });
    }
    return projects.get(config);
  }

  function owningProject(config, importer, visited) {
    if (visited.has(config) || !host.fileExists(config) || projectErrors.has(relative(config))) return undefined;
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
      let options = defaults;
      if (config && (!scanDependencies || !projectErrors.has(relative(config)))) {
        options = (owningProject(config, importer, new Set()) ?? readConfig(config)).options;
      } else if (scanDependencies) {
        const owners = alternateOwners.get(relative(importer)) ?? [];
        const owner = owners.sort((a, b) => path.dirname(b).length - path.dirname(a).length || a.localeCompare(b))[0];
        if (owner) options = readConfig(owner).options;
      }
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

  function resolve(specifier, importer, options = optionsFor(importer)) {
    const clean = cleanSpecifier(specifier);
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

  const programOptions = {...defaults, noEmit: true, noResolve: true, allowJs: scanDependencies, types: [], skipLibCheck: true};
  const compilerHost = ts.createCompilerHost(programOptions);
  compilerHost.fileExists = host.fileExists;
  compilerHost.directoryExists = host.directoryExists;
  compilerHost.readFile = host.readFile;
  compilerHost.getSourceFile = (file, version) => {
    const text = host.readFile(file);
    return text === undefined ? undefined : ts.createSourceFile(file, text, version, true);
  };
  if (!scanDependencies) {
    compilerHost.resolveModuleNameLiterals = (literals, containingFile) => literals.map(literal => ({resolvedModule: resolve(literal.text, containingFile)}));
  }
  const program = ts.createProgram([...provided.keys()], programOptions, compilerHost);
  const checker = program.getTypeChecker();
  function dependencyOptions(importer) {
    const options = new Set([optionsFor(importer)]);
    for (const owner of alternateOwners.get(relative(importer)) ?? []) options.add(readConfig(owner).options);
    return options;
  }
  function localSpecifier(spec, importer) {
    const clean = cleanSpecifier(spec);
    if (clean.startsWith('.') || clean.startsWith('/')) {
      return !scanDependencies || !externalPath(path.resolve(path.dirname(importer), clean));
    }
    const alias = configuredAlias(clean);
    return clean.startsWith('#') || owns(clean) ||
      (alias !== undefined && (!scanDependencies || !externalPath(alias))) ||
      [...dependencyOptions(importer)].some(options => {
        const base = options.baseUrl ?? options.pathsBasePath ?? path.dirname(importer);
        return Object.entries(options.paths ?? {}).some(([pattern, targets]) => {
          const match = aliasMatch(pattern, clean);
          return match && (!scanDependencies || targets.some(target =>
            !externalPath(path.resolve(base, target.replace('*', () => match[1])))));
        }) || (scanDependencies && options.baseUrl && clean.includes('/') &&
          directories.has(path.resolve(options.baseUrl, clean.split('/')[0])));
      });
  }
  const urlDirectory = (specifier, importer) => {
    const clean = cleanSpecifier(specifier);
    const target = path.resolve(path.dirname(importer), clean);
    // A slash-terminated URL identifies a directory even before its build creates it.
    return inside(target) && (clean.endsWith('/') || directories.has(target));
  };
  function dependencyTargets(specifier, importer) {
    const clean = cleanSpecifier(specifier);
    const optionsSet = dependencyOptions(importer);
    const targets = new Set();
    const add = module => {
      const target = module && relative(workspacePath(module.resolvedFileName));
      if (target && tracked.has(target)) targets.add(target);
    };
    for (const options of optionsSet) add(resolve(specifier, importer, options));
    if (clean.startsWith('.')) {
      const candidate = relative(path.resolve(path.dirname(importer), clean));
      if (tracked.has(candidate)) targets.add(candidate);
    }
    // The compiler normally follows "types" before runtime exports. Resolve import and
    // require separately with the package's type-only entries hidden from the resolver.
    if (!clean.startsWith('.') && !clean.startsWith('/')) {
      const runtimeHost = {...host, readFile: file => {
        const text = host.readFile(file);
        if (!text || path.basename(file) !== 'package.json') return text;
        try {
          const manifest = JSON.parse(text);
          function withoutTypes(value) {
            if (!value || typeof value !== 'object') return value;
            if (Array.isArray(value)) return value.map(withoutTypes);
            return Object.fromEntries(Object.entries(value).filter(([key]) =>
              key !== 'types' && !key.startsWith('types@')).map(([key, entry]) => [key, withoutTypes(entry)]));
          }
          delete manifest.types;
          delete manifest.typings;
          manifest.exports = withoutTypes(manifest.exports);
          manifest.imports = withoutTypes(manifest.imports);
          return JSON.stringify(manifest);
        } catch { return text; }
      }};
      for (const options of optionsSet) {
        for (const mode of [ts.ModuleKind.ESNext, ts.ModuleKind.CommonJS]) {
          const runtimeOptions = mode === ts.ModuleKind.CommonJS
            ? {...options, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext} : options;
          add(ts.resolveModuleName(clean, importer, runtimeOptions, runtimeHost, undefined, undefined, mode).resolvedModule);
        }
      }
    }
    return [...targets];
  }
  return {program, checker, tracked, absolute, relative, resolve, localSpecifier, dependencyTargets, urlDirectory,
    projects: validProjects, projectErrors, owningConfig: importer => optionsFor(importer).configFilePath};

}
