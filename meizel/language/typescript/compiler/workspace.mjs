// Give TypeScript's own resolver the same package links a workspace install would expose.
import path from 'node:path';

function packageName(specifier) {
  const parts = specifier.split('/');
  const names = parts.slice(0, specifier.startsWith('@') ? 2 : 1);
  if (specifier.startsWith('@') && (names.length !== 2 || names[0] === '@')) return undefined;
  if (names.some(name => ['', '.', '..'].includes(name) || name.includes('\\'))) return undefined;
  return names.join('/');
}

export function workspace(ts, root, files, packageDirs) {
  const packages = new Map();
  const selected = new Set(packageDirs.map(dir => dir.replace(/^(\.\/)+|\/+$/g, '') || '.'));
  for (const file of files) {
    if (path.posix.basename(file) !== 'package.json') continue;
    const directory = path.posix.dirname(file);
    if (selected.size && !selected.has(directory)) continue;
    const text = ts.sys.readFile(path.join(root, file));
    if (text === undefined) continue;
    let manifest;
    try { manifest = JSON.parse(text); }
    catch { continue; }
    const name = manifest?.name;
    if (typeof name === 'string' && packageName(name) === name) {
      // Multiple owners make a bare package import ambiguous.
      packages.set(name, packages.has(name) ? null : path.join(root, directory));
    }
  }

  function dependencyPath(file) {
    const relative = path.relative(root, file).split(path.sep).join('/');
    if (relative.startsWith('../')) return undefined;
    return /(?:^|\/)node_modules\/(.*)/.exec(relative)?.[1];
  }

  function workspacePath(file) {
    const rest = dependencyPath(file);
    const name = rest && packageName(rest);
    const directory = name && packages.get(name);
    return directory ? path.join(directory, rest.slice(name.length)) : file;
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
  return {workspacePath, virtualDirectory, owns};
}
