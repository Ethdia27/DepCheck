import { ProjectBuilder } from '../builder.js';
import {
  addNpmImporter,
  npmDeclarations,
  npmRequirementSource,
  parseNpmAlias,
} from './npm-common.js';
import type { FileParser } from './types.js';

export const packageJsonParser: FileParser = {
  id: 'package.json',
  ecosystem: 'npm',
  kind: 'manifest',
  priority: 0,
  matches: (name) => name === 'package.json',
  parse({ directory, files }) {
    const builder = new ProjectBuilder('npm', 'npm', 'manifest-only');
    const importer = addNpmImporter(builder, files, directory)!;
    for (const { name, range, scope } of npmDeclarations(importer.manifest)) {
      // A project's own peer dependencies are for its consumers to install.
      if (scope === 'peer') continue;
      const source = npmRequirementSource(range);
      if (source.type === 'workspace') continue;
      const alias = parseNpmAlias(range);
      builder.requirement({
        from: importer.id,
        name: alias?.name ?? name,
        range: alias?.range ?? range,
        scope,
        source,
      });
    }
    return builder.build();
  },
};
