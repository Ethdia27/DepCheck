import { createRequire } from 'node:module';
import { resolveDocUrl } from 'module-replacements/dist/util.js';

/** Community-maintained data from the e18e project (MIT). */
export interface Alternative {
  /** Package name, or null when the platform already offers the feature. */
  name: string | null;
  note: string;
  url?: string;
}

export interface AlternativeSet {
  kind: 'preferred' | 'native' | 'simple';
  alternatives: Alternative[];
}

interface Manifest {
  mappings: Record<string, { replacements: string[]; url?: Url }>;
  replacements: Record<
    string,
    {
      id: string;
      type: 'documented' | 'native' | 'simple' | 'removal';
      replacementModule?: string;
      description?: string;
      url?: Url;
      engines?: { engine: string; minVersion: string }[];
    }
  >;
}
type Url = string | { type: string; id: string };

let manifests: [AlternativeSet['kind'], Manifest][] | undefined;
function load(): [AlternativeSet['kind'], Manifest][] {
  if (!manifests) {
    const require = createRequire(import.meta.url);
    manifests = [
      ['native', require('module-replacements/manifests/native.json')],
      ['simple', require('module-replacements/manifests/micro-utilities.json')],
      ['preferred', require('module-replacements/manifests/preferred.json')],
    ];
  }
  return manifests;
}

/** Documented alternatives for an npm package. */
export function findAlternatives(name: string): AlternativeSet | null {
  for (const [kind, manifest] of load()) {
    if (!Object.hasOwn(manifest.mappings, name)) continue;
    const mapping = manifest.mappings[name]!;
    const guide = resolveDocUrl(mapping.url);
    const alternatives = mapping.replacements.flatMap((id): Alternative[] => {
      const replacement = manifest.replacements[id];
      if (!replacement) return [];
      const url = resolveDocUrl(replacement.url) ?? guide;
      const node = replacement.engines?.find((e) => e.engine === 'nodejs')?.minVersion;
      return [
        {
          name: replacement.type === 'documented' ? (replacement.replacementModule ?? id) : null,
          note:
            replacement.description ??
            (replacement.type === 'native'
              ? `Built in: \`${id}\`${node ? ` (Node.js ${node} and later)` : ''}`
              : 'Listed as a maintained alternative'),
          ...(url ? { url } : {}),
        },
      ];
    });
    if (alternatives.length > 0) return { kind, alternatives };
  }
  return null;
}

const SUCCESSOR =
  /\b(?:use|replaced (?:by|with)|moved to|renamed to|in favou?r of|switch to|migrate to)\s+[`'"]?(@[\w.-]+\/[\w.-]*\w|[a-z][\w.-]*\w)[`'"]?(?=\s+instead|\s*[,;)!]|\.(?:\s|$)|\s*$)/i;
const NOT_A_NAME =
  /^(?:it|this|that|the|a|an|another|something|native|npm|yarn|version|latest|v?\d.*)$/i;

/** Package named as the successor in a maintainer's deprecation message. */
export function successorFromMessage(message: string): string | null {
  const name = SUCCESSOR.exec(message)?.[1];
  return name && !NOT_A_NAME.test(name) && !name.includes('://') ? name : null;
}
