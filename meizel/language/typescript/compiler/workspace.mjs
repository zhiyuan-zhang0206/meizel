// Give TypeScript's own resolver the same package links a workspace install would expose.
import path from 'node:path';

function packageName(specifier) {
  const parts = specifier.split('/');
  const names = parts.slice(0, specifier.startsWith('@') ? 2 : 1);
  if (specifier.startsWith('@') && (names.length !== 2 || names[0] === '@')) return undefined;
  if (names.some(name => ['', '.', '..'].includes(name) || name.includes('\\'))) return undefined;
  return names.join('/');
}

const dependencyFields = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];
const outputFamilies = [
  ['.d.ts', '.ts', '.tsx', '.js', '.jsx'],
  ['.d.mts', '.mts', '.mjs'],
  ['.d.cts', '.cts', '.cjs'],
];

export function workspace(ts, root, files, packageDirs, snapshot) {
  const packages = new Map();
  const manifests = new Map();
  const tracked = new Set(snapshot ? files.map(file => path.join(root, file)) : []);
  const sourcePaths = new Set(tracked);
  if (snapshot) for (const file of tracked) {
    let parent = path.dirname(file);
    while (parent !== root && !sourcePaths.has(parent)) {
      sourcePaths.add(parent);
      parent = path.dirname(parent);
    }
  }
  const selected = new Set(packageDirs.map(dir => dir.replace(/^(\.\/)+|\/+$/g, '') || '.'));
  for (const file of files) {
    if (path.posix.basename(file) !== 'package.json') continue;
    const directory = path.posix.dirname(file);
    const text = ts.sys.readFile(path.join(root, file));
    if (text === undefined) continue;
    let manifest;
    try { manifest = JSON.parse(text); }
    catch { continue; }
    const location = path.join(root, directory);
    manifests.set(location, manifest);
    if (selected.size && !selected.has(directory)) continue;
    const name = manifest?.name;
    if (typeof name === 'string' && packageName(name) === name) {
      // Multiple owners make a bare package import ambiguous.
      packages.set(name, packages.has(name) ? null : location);
    }
  }

  function dependencyPath(file) {
    const relative = path.relative(root, file).split(path.sep).join('/');
    if (relative.startsWith('../')) return undefined;
    return /(?:^|\/)node_modules\/(.*)/.exec(relative)?.[1];
  }

  const packageRoots = new Set([...packages.values()].filter(Boolean));
  function workspacePath(file) {
    const rest = dependencyPath(file);
    const name = rest && packageName(rest);
    const directory = name && packages.get(name);
    const target = directory ? path.join(directory, rest.slice(name.length)) : file;
    if (!snapshot || sourcePaths.has(target)) return target;
    const match = /^(.*)\/dist(?:\/(.*))?$/.exec(target);
    if (!match || !packageRoots.has(match[1])) return target;
    const source = path.join(match[1], 'src', match[2] ?? '');
    for (const family of outputFamilies) {
      const suffix = family.find(ext => source.endsWith(ext));
      if (!suffix) continue;
      // A generated entry is useful as a source edge only when it has one tracked counterpart.
      const candidates = family.map(ext => source.slice(0, -suffix.length) + ext)
        .filter(candidate => tracked.has(candidate));
      return candidates.length === 1 ? candidates[0] : target;
    }
    return sourcePaths.has(source) && !tracked.has(source) ? source : target;
  }

  function externalPath(file) {
    const tail = dependencyPath(file);
    const name = tail && packageName(tail);
    return !!name && !packages.has(name);
  }

  function externalConfig(specifier, config) {
    if (specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('#')) return false;
    const name = packageName(specifier);
    if (!name || packages.has(name)) return false;
    for (let dir = path.dirname(config); dir === root || dir.startsWith(root + path.sep); dir = path.dirname(dir)) {
      const manifest = manifests.get(dir);
      const versions = dependencyFields.map(field => manifest?.[field]?.[name])
        .filter(version => typeof version === 'string');
      if (versions.length) return versions.every(version => !/^(?:workspace|file|link|portal):/.test(version));
      if (dir === root) break;
    }
    return false;
  }

  function virtualDirectory(dir) {
    if (!packages.size) return false;
    const relative = path.relative(root, dir);
    if (relative === '..' || relative.startsWith('..' + path.sep)) return false;
    if (path.basename(dir) === 'node_modules') return true;
    const scope = dependencyPath(dir);
    return scope?.startsWith('@') && !scope.includes('/') &&
      [...packages.keys()].some(name => name.startsWith(scope + '/'));
  }

  const owns = specifier => packages.has(packageName(specifier));
  return {workspacePath, virtualDirectory, owns, externalPath, externalConfig};
}
