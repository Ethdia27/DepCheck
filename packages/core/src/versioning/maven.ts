import { inInterval, parseIntervals } from './interval.js';
import type { VersionScheme } from './types.js';

/**
 * A port of Maven's `ComparableVersion` ordering. Items are numbers, qualifier
 * strings or nested lists, introduced by `-` and digit/letter transitions.
 */
type Item = bigint | string | Item[];

const QUALIFIERS = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp'];
const RELEASE_INDEX = String(QUALIFIERS.indexOf(''));
const ALIASES: Record<string, string> = { ga: '', final: '', release: '', cr: 'rc' };
const SHORTHAND: Record<string, string> = { a: 'alpha', b: 'beta', m: 'milestone' };

function qualifier(text: string, followedByDigit: boolean): string {
  const expanded = followedByDigit ? (SHORTHAND[text] ?? text) : text;
  return ALIASES[expanded] ?? expanded;
}

function comparableQualifier(text: string): string {
  const index = QUALIFIERS.indexOf(text);
  return index === -1 ? `${QUALIFIERS.length}-${text}` : String(index);
}

function isNull(item: Item): boolean {
  if (typeof item === 'bigint') return item === 0n;
  return item.length === 0;
}

function normalise(list: Item[]): void {
  for (let i = list.length - 1; i >= 0; i--) {
    const item = list[i]!;
    if (isNull(item)) list.splice(i, 1);
    else if (!Array.isArray(item)) break;
  }
}

function parse(version: string): Item[] {
  const text = version.toLowerCase();
  const root: Item[] = [];
  const stack: Item[][] = [root];
  let list = root;
  let digits = false;
  let start = 0;

  const nest = () => {
    const child: Item[] = [];
    list.push(child);
    stack.push(child);
    list = child;
  };
  const take = (end: number, followedByDigit = false): Item => {
    const token = text.slice(start, end);
    return digits ? BigInt(token) : qualifier(token, followedByDigit);
  };

  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '.' || c === '-') {
      list.push(i === start ? 0n : take(i));
      start = i + 1;
      if (c === '-') nest();
    } else if (c >= '0' && c <= '9') {
      if (!digits && i > start) {
        // `.x1` orders like `-x1`: a qualifier always opens its own list.
        if (list.length > 0) nest();
        list.push(take(i, true));
        start = i;
        nest();
      }
      digits = true;
    } else {
      if (digits && i > start) {
        list.push(take(i));
        start = i;
        nest();
      }
      digits = false;
    }
  }
  if (text.length > start) {
    if (!digits && list.length > 0) nest();
    list.push(take(text.length));
  }
  while (stack.length > 0) normalise(stack.pop()!);
  return root;
}

function compareText(a: string, b: string): number {
  return a === b ? 0 : a < b ? -1 : 1;
}

function compareItems(a: Item | undefined, b: Item | undefined): number {
  if (a === undefined) return b === undefined ? 0 : -compareItems(b, undefined);
  if (typeof a === 'bigint') {
    if (b === undefined) return a === 0n ? 0 : 1;
    if (typeof b === 'bigint') return a === b ? 0 : a < b ? -1 : 1;
    return 1;
  }
  if (typeof a === 'string') {
    if (b === undefined) return compareText(comparableQualifier(a), RELEASE_INDEX);
    if (typeof b === 'string') return compareText(comparableQualifier(a), comparableQualifier(b));
    return -1;
  }
  if (b === undefined) {
    for (const item of a) {
      const result = compareItems(item, undefined);
      if (result !== 0) return result;
    }
    return 0;
  }
  if (typeof b === 'bigint') return -1;
  if (typeof b === 'string') return 1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const result = compareItems(a[i], b[i]);
    if (result !== 0) return result;
  }
  return 0;
}

const cache = new Map<string, Item[]>();
function parsed(version: string): Item[] {
  let result = cache.get(version);
  if (!result) {
    if (cache.size > 50_000) cache.clear();
    result = parse(version);
    cache.set(version, result);
  }
  return result;
}

const compare = (a: string, b: string): number => compareItems(parsed(a), parsed(b));
const PRERELEASE =
  /(?:^|[.\-_\d])(?:alpha|beta|milestone|snapshot|preview|pre|rc|cr|ea|dev|[abm](?=\d))(?:$|[.\-_\d])/i;
const isInterval = (range: string): boolean => /^\s*[[(]/.test(range);

export const mavenScheme: VersionScheme = {
  id: 'maven',
  // Maven accepts any non-empty token without range or property syntax.
  isValid: (v) => v !== '' && !/[\s[\](),${}]/.test(v),
  compare,
  isPrerelease: (v) => PRERELEASE.test(v),
  isValidRange: (r) =>
    isInterval(r) ? parseIntervals(r) !== null : mavenScheme.isValid(r.trim()),
  satisfies: (v, r) => {
    // A bare version is a soft requirement that mediation may override.
    if (!isInterval(r)) return mavenScheme.isValid(r.trim());
    return parseIntervals(r)?.some((i) => inInterval(v, i, compare)) ?? false;
  },
  release: (v) => {
    const match = /^\d+(?:\.\d+)*/.exec(v);
    return match ? match[0].split('.').map(Number) : null;
  },
  preferredVersion: (r) => (isInterval(r) ? null : r.trim() || null),
};
