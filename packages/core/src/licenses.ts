import correct from 'spdx-correct';
import parseSpdx, { type Info } from 'spdx-expression-parse';

/** Ordered from least to most restrictive for downstream users. */
export const LICENSE_CATEGORIES = [
  'public-domain',
  'permissive',
  'weak-copyleft',
  'strong-copyleft',
  'network-copyleft',
  'source-available',
  'proprietary',
  'unknown',
] as const;
export type LicenseCategory = (typeof LICENSE_CATEGORIES)[number];

export interface LicenseAssessment {
  /** What the source declared, verbatim. */
  declared: string | null;
  /** Valid SPDX expression, when the declaration could be understood. */
  expression: string | null;
  /** Individual licence identifiers in the expression. */
  ids: string[];
  category: LicenseCategory;
  /** True when `expression` was inferred from a non-SPDX declaration. */
  normalized: boolean;
}

const RULES: [RegExp, LicenseCategory][] = [
  [/^(CC0-|Unlicense$|0BSD$|PDDL-|SAX-PD|blessing$|CC-PDDC$|MIT-0$)/, 'public-domain'],
  [
    /^(SSPL-|BUSL-|Elastic-|CC-BY-NC|PolyForm-|Parity-|Prosperity-|RSAL|CC-BY-ND)/,
    'source-available',
  ],
  [/^(AGPL-|RPL-|OSL-|EUPL-|CPAL-)/, 'network-copyleft'],
  [
    /^(LGPL-|MPL-|EPL-|CDDL-|CPL-|APSL-|MS-RL$|CECILL-C$|Ruby$|ErlPL-|SPL-|Artistic-1|OFL-|LPL-|NPL-)/,
    'weak-copyleft',
  ],
  [/^(GPL-|CECILL-(1|2)|CC-BY-SA|Sleepycat$|QPL-|copyleft-next)/, 'strong-copyleft'],
  [
    /^(MIT|Apache-|BSD-|ISC$|Zlib$|zlib-|X11|Python-|PSF-|CNRI-|BSL-1|Artistic-2|CC-BY-\d|AFL-|WTFPL$|NCSA$|PostgreSQL$|Unicode-|OpenSSL|curl$|libpng|FTL$|HPND|NTP|W3C|MS-PL$|BlueOak-|TCL$|Info-ZIP$|IJG$|ICU$|Libpng|ZPL-|UPL-|MulanPSL-|EDL-|JSON$|bzip2-|SMLNJ$|Vim$|ECL-|AML$|FSFAP|Beerware$|CDLA-Permissive|LicenseRef-scancode-public-domain$|Naumen$|Xnet$|Fair$|EFL-|Intel$)/,
    'permissive',
  ],
];

export function categorizeLicenseId(id: string): LicenseCategory {
  for (const [pattern, category] of RULES) if (pattern.test(id)) return category;
  return 'unknown';
}

const rank = (c: LicenseCategory): number => LICENSE_CATEGORIES.indexOf(c);

function assess(node: Info): { ids: string[]; category: LicenseCategory } {
  if ('license' in node) {
    let category = categorizeLicenseId(node.license);
    // Linking exceptions relax strong copyleft for consumers.
    if (node.exception && category === 'strong-copyleft') category = 'weak-copyleft';
    return { ids: [node.license], category };
  }
  const left = assess(node.left);
  const right = assess(node.right);
  const pick = node.conjunction === 'or' ? Math.min : Math.max;
  return {
    ids: [...new Set([...left.ids, ...right.ids])],
    category: LICENSE_CATEGORIES[pick(rank(left.category), rank(right.category))]!,
  };
}

function render(node: Info, nested = false): string {
  if ('license' in node) {
    return `${node.license}${node.plus ? '+' : ''}${node.exception ? ` WITH ${node.exception}` : ''}`;
  }
  const text = `${render(node.left, true)} ${node.conjunction.toUpperCase()} ${render(node.right, true)}`;
  return nested ? `(${text})` : text;
}

function tryParse(expression: string): Info | null {
  try {
    return parseSpdx(expression);
  } catch {
    return null;
  }
}

const PROPRIETARY = /^(UNLICENSED|proprietary|commercial|all rights reserved|other\/proprietary)/i;

const COMMON_NAMES: [RegExp, string][] = [
  [/^(the )?apache( software)?( license)?,?( version)? ?v?2(\.0)?( license)?$/i, 'Apache-2.0'],
  [/^(the )?(new|modified|revised|3-clause) bsd( license)?$/i, 'BSD-3-Clause'],
  [/^bsd[- ]3[- ]clause( license)?$/i, 'BSD-3-Clause'],
  [/^(the )?(simplified|2-clause) bsd( license)?$/i, 'BSD-2-Clause'],
  [/^(the )?mit( license)?( \(mit\))?$/i, 'MIT'],
  [/^eclipse public license(,? -? ?v(ersion)?)? ?1\.0$/i, 'EPL-1.0'],
  [/^eclipse public license(,? -? ?v(ersion)?)? ?\.? ?2\.0$/i, 'EPL-2.0'],
  [/^gnu lesser general public license$/i, 'LGPL-2.1-or-later'],
  [/^(gnu )?(agpl|affero).*3/i, 'AGPL-3.0-or-later'],
];

/**
 * Interprets a licence declaration. Free-text names are mapped to the closest
 * SPDX identifier and flagged as `normalized` so that callers can say so.
 */
export function assessLicense(declared: string | null | undefined): LicenseAssessment {
  const text = declared?.trim() ?? '';
  const unknown: LicenseAssessment = {
    declared: text || null,
    expression: null,
    ids: [],
    category: 'unknown',
    normalized: false,
  };
  if (text === '') return unknown;
  if (PROPRIETARY.test(text)) return { ...unknown, category: 'proprietary' };
  if (/^see license in/i.test(text)) return unknown;

  // Cargo's legacy "MIT/Apache-2.0" means OR.
  const candidate = /^[\w.+-]+(\/[\w.+-]+)+$/.test(text) ? text.split('/').join(' OR ') : text;
  let node = tryParse(candidate);
  let normalized = false;
  if (!node && text.length <= 100) {
    const known = COMMON_NAMES.find(([pattern]) => pattern.test(text))?.[1];
    const corrected = known ?? correct(text, { upgrade: false });
    node = corrected ? tryParse(corrected) : null;
    normalized = node !== null;
  }
  if (!node) return unknown;
  return { declared: text, expression: render(node), normalized, ...assess(node) };
}

/** Whether an expression can be satisfied using only the given licence ids. */
export function licenseSatisfies(expression: string, allowed: ReadonlySet<string>): boolean {
  const node = tryParse(expression);
  if (!node) return false;
  const check = (n: Info): boolean => {
    if ('license' in n) {
      return allowed.has(render(n)) || allowed.has(n.license);
    }
    return n.conjunction === 'or'
      ? check(n.left) || check(n.right)
      : check(n.left) && check(n.right);
  };
  return check(node);
}
