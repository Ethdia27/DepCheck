import { asObject, parseJson } from './data.js';
import { basenameOf, directoryOf, type ProjectFiles } from './files.js';

const TEXT =
  /\.(?:[cm]?[jt]sx?|vue|svelte|astro|mdx?|html?|json5?|ya?ml|toml|css|scss|sass|less|sh)$|(?:^|\/)\.[\w-]+rc$|(?:^|\/)Dockerfile$/;
const LOCKFILES = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/;
const MAX_TOTAL_BYTES = 200 * 1024 * 1024;

/** Loaded by frameworks or bundlers without ever being mentioned in code. */
const IMPLICIT =
  /^(?:@types\/|react-dom$|react-native-web$|sharp$|encoding$|bufferutil$|utf-8-validate$|tslib$|regenerator-runtime$|core-js$|@babel\/runtime$|pg-native$)/;

export interface UnusedDependency {
  name: string;
  directory: string;
  filesSearched: number;
}

/**
 * Production dependencies of npm projects whose name appears in no source or
 * configuration file. The search is a plain text match on purpose: it misses
 * unused packages with common names, but rarely accuses one that is in use.
 */
export function findUnusedNpmDependencies(files: ProjectFiles): UnusedDependency[] {
  const listing = files.list();
  const manifests = listing.filter((f) => basenameOf(f) === 'package.json');
  if (manifests.length === 0) return [];

  const wanted = manifests.flatMap((path) => {
    try {
      const manifest = parseJson(path, files.read(path) ?? '{}');
      // Everything but the declaration itself counts as a mention.
      const { dependencies, devDependencies: _dev, ...rest } = manifest;
      const directory = directoryOf(path);
      return Object.keys(asObject(dependencies))
        .filter((name) => !IMPLICIT.test(name) && !JSON.stringify(rest).includes(name))
        .map((name) => ({ name, directory }));
    } catch {
      return []; // Broken manifests are reported by the parser.
    }
  });
  if (wanted.length === 0) return [];

  const searched = new Map<string, number>();
  const used = new Set<string>();
  let budget = MAX_TOTAL_BYTES;
  for (const file of listing) {
    if (!TEXT.test(file) || LOCKFILES.test(file) || basenameOf(file) === 'package.json') continue;
    const text = files.read(file);
    if (text === null) continue;
    budget -= text.length;
    // An incomplete search cannot prove that something is unused.
    if (budget < 0) return [];
    for (const { name, directory } of wanted) {
      if (directory !== '' && !file.startsWith(`${directory}/`)) continue;
      searched.set(directory, (searched.get(directory) ?? 0) + 1);
      const id = `${directory}\0${name}`;
      if (!used.has(id) && text.includes(name)) used.add(id);
    }
  }
  return wanted
    .filter(({ name, directory }) => searched.has(directory) && !used.has(`${directory}\0${name}`))
    .map(({ name, directory }) => ({
      name,
      directory,
      filesSearched:
        searched.get(directory)! / wanted.filter((w) => w.directory === directory).length,
    }));
}
