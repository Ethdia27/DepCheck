// Bundles the action into one file, because GitHub runs it from a checkout
// without installing anything. The result is committed and checked in CI.
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = fileURLToPath(new URL('..', import.meta.url));
const output = path.join(root, 'dist-action');
rmSync(output, { recursive: true, force: true });

const { metafile } = await build({
  absWorkingDir: root,
  entryPoints: ['src/main.ts'],
  outfile: 'dist-action/index.js',
  bundle: true,
  platform: 'node',
  target: 'node24',
  format: 'esm',
  // Readable enough to be reviewed, at a fraction of the size.
  minifySyntax: true,
  minifyWhitespace: true,
  metafile: true,
  plugins: [
    {
      name: 'jiti-static',
      setup({ onResolve, resolve }) {
        // The default entry loads its compiler from a path that a bundle lacks.
        onResolve({ filter: /^jiti$/ }, ({ kind, importer, resolveDir }) =>
          resolve('jiti/static', { kind, importer, resolveDir }),
        );
      },
    },
  ],
  legalComments: 'none',
  // CommonJS dependencies expect a `require` function.
  banner: {
    js: "import{createRequire as __createRequire}from'node:module';const require=__createRequire(import.meta.url);",
  },
});

/** Every bundled package with its licence text, as the licences demand. */
const packages = new Map();
for (const input of Object.keys(metafile.inputs)) {
  let directory = path.dirname(path.resolve(root, input));
  if (!directory.includes(`${path.sep}node_modules${path.sep}`)) continue;
  while (!isPackage(directory)) directory = path.dirname(directory);
  const { name, version, license, author, repository } = JSON.parse(
    readFileSync(path.join(directory, 'package.json'), 'utf8'),
  );
  if (packages.has(`${name}@${version}`)) continue;
  const texts = readdirSync(directory)
    .filter((f) => /^(licen[cs]e|copying|notice)/i.test(f))
    .sort()
    .map((f) => readFileSync(path.join(directory, f), 'utf8').trim());
  if (texts.length === 0) {
    const holder = typeof author === 'string' ? author : author?.name;
    const source = typeof repository === 'string' ? repository : repository?.url;
    texts.push(
      `By ${holder ?? 'its contributors'}. Source: ${source ?? 'npm'}. Included unchanged.\nLicence: https://spdx.org/licenses/${license}.html`,
    );
  }
  packages.set(
    `${name}@${version}`,
    [`${name} ${version} (${license ?? 'see below'})`, ...texts].join('\n\n'),
  );
}
function isPackage(directory) {
  const file = path.join(directory, 'package.json');
  return existsSync(file) && JSON.parse(readFileSync(file, 'utf8')).name !== undefined;
}
const notices = [...packages].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, text]) => text);
writeFileSync(
  path.join(output, 'THIRD_PARTY_LICENSES.txt'),
  `This bundle contains the following packages.\n\n${notices.join(`\n\n${'-'.repeat(72)}\n\n`)}\n`,
);
console.log(`Bundled ${packages.size} packages`);
