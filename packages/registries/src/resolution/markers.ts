import { getEcosystem } from '@depcheck/core';

/**
 * PEP 508 environment used when estimating a resolution: CPython on 64-bit
 * Linux with no extras. Reports say that this is an assumption.
 */
export const DEFAULT_ENVIRONMENT: Record<string, string> = {
  python_version: '3.13',
  python_full_version: '3.13.0',
  implementation_version: '3.13.0',
  os_name: 'posix',
  sys_platform: 'linux',
  platform_system: 'Linux',
  platform_machine: 'x86_64',
  platform_release: '',
  platform_version: '',
  platform_python_implementation: 'CPython',
  implementation_name: 'cpython',
  extra: '',
};

const TOKEN =
  /\s*(?:(\()|(\))|(and|or)\b|(not\s+in|in)\b|(===|[<>=!~]=|[<>])|"([^"]*)"|'([^']*)'|([a-z_.]+))/y;

type Token = { type: 'open' | 'close' } | { type: 'bool' | 'op' | 'value' | 'name'; text: string };

function tokenize(marker: string): Token[] | null {
  const tokens: Token[] = [];
  TOKEN.lastIndex = 0;
  const end = marker.trimEnd().length;
  while (TOKEN.lastIndex < end) {
    const m = TOKEN.exec(marker);
    if (!m) return null;
    if (m[1]) tokens.push({ type: 'open' });
    else if (m[2]) tokens.push({ type: 'close' });
    else if (m[3]) tokens.push({ type: 'bool', text: m[3] });
    else if (m[4]) tokens.push({ type: 'op', text: m[4].replace(/\s+/, ' ') });
    else if (m[5]) tokens.push({ type: 'op', text: m[5] });
    else if (m[8]) tokens.push({ type: 'name', text: m[8] });
    else tokens.push({ type: 'value', text: m[6] ?? m[7] ?? '' });
  }
  return tokens;
}

function compare(left: string, operator: string, right: string): boolean {
  if (operator === 'in') return right.includes(left);
  if (operator === 'not in') return !right.includes(left);
  const { versioning } = getEcosystem('pypi');
  if (versioning.isValid(left) && versioning.isValidRange(`${operator}${right}`)) {
    return versioning.satisfies(left, `${operator}${right}`);
  }
  switch (operator) {
    case '==':
    case '===':
      return left === right;
    case '!=':
      return left !== right;
    case '<':
      return left < right;
    case '<=':
      return left <= right;
    case '>':
      return left > right;
    case '>=':
      return left >= right;
    default:
      return false;
  }
}

/** Evaluates a marker. Markers we cannot parse count as true. */
export function evaluateMarker(
  marker: string,
  environment: Record<string, string> = DEFAULT_ENVIRONMENT,
): boolean {
  const tokens = tokenize(marker);
  if (!tokens) return true;
  let index = 0;
  const operand = (): string => {
    const token = tokens[index++];
    if (token?.type === 'value') return token.text;
    if (token?.type === 'name') return environment[token.text] ?? '';
    throw new Error('operand expected');
  };
  const atom = (): boolean => {
    if (tokens[index]?.type === 'open') {
      index++;
      const value = or();
      if (tokens[index++]?.type !== 'close') throw new Error('")" expected');
      return value;
    }
    const left = operand();
    const operator = tokens[index++];
    if (operator?.type !== 'op') throw new Error('operator expected');
    return compare(left, operator.text, operand());
  };
  const isBool = (text: string) => {
    const token = tokens[index];
    return token?.type === 'bool' && token.text === text;
  };
  const and = (): boolean => {
    let value = atom();
    while (isBool('and')) {
      index++;
      value = atom() && value;
    }
    return value;
  };
  const or = (): boolean => {
    let value = and();
    while (isBool('or')) {
      index++;
      value = and() || value;
    }
    return value;
  };
  try {
    const value = or();
    return index === tokens.length ? value : true;
  } catch {
    return true;
  }
}
