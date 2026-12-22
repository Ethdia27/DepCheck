/** Interval notation shared by Maven and NuGet: `[1.0,2.0)`, `(,1.0]`, `[1.0]`. */
export interface Interval {
  lower: string | null;
  lowerInclusive: boolean;
  upper: string | null;
  upperInclusive: boolean;
}

const INTERVAL = /([[(])\s*([^,[\]()]*?)\s*(?:(,)\s*([^,[\]()]*?)\s*)?([\])])/y;

/** Parses one or more comma separated intervals. Returns null when malformed. */
export function parseIntervals(input: string): Interval[] | null {
  const text = input.trim();
  const intervals: Interval[] = [];
  let index = 0;
  while (index < text.length) {
    INTERVAL.lastIndex = index;
    const match = INTERVAL.exec(text);
    if (!match) return null;
    const [whole, open, first, comma, second, close] = match;
    if (!comma) {
      // A single value is only meaningful as an exact, inclusive pin.
      if (!first || open !== '[' || close !== ']') return null;
      intervals.push({ lower: first, lowerInclusive: true, upper: first, upperInclusive: true });
    } else {
      intervals.push({
        lower: first || null,
        lowerInclusive: open === '[',
        upper: second || null,
        upperInclusive: close === ']',
      });
    }
    index += whole.length;
    const separator = /^\s*,\s*/.exec(text.slice(index));
    if (separator) index += separator[0].length;
    else if (index < text.length) return null;
  }
  return intervals.length > 0 ? intervals : null;
}

export function inInterval(
  version: string,
  interval: Interval,
  compare: (a: string, b: string) => number,
): boolean {
  if (interval.lower !== null) {
    const c = compare(version, interval.lower);
    if (c < 0 || (c === 0 && !interval.lowerInclusive)) return false;
  }
  if (interval.upper !== null) {
    const c = compare(version, interval.upper);
    if (c > 0 || (c === 0 && !interval.upperInclusive)) return false;
  }
  return true;
}
