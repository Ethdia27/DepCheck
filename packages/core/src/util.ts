const DAY = 86_400_000;

export function daysBetween(from: string | Date, to: string | Date): number {
  return (new Date(to).getTime() - new Date(from).getTime()) / DAY;
}

/** Runs `worker` over `items` with bounded concurrency, preserving order. */
export async function mapConcurrent<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const run = async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await worker(items[index]!, index);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, run));
  return results;
}

/** Matches `*` against any run of characters, and nothing else specially. */
export function wildcardMatch(pattern: string, value: string): boolean {
  const parts = pattern.split('*');
  if (parts.length === 1) return pattern === value;
  if (!value.startsWith(parts[0]!)) return false;
  let position = parts[0]!.length;
  for (const part of parts.slice(1, -1)) {
    const index = value.indexOf(part, position);
    if (index === -1) return false;
    position = index + part.length;
  }
  const last = parts.at(-1)!;
  return value.length - position >= last.length && value.endsWith(last);
}

export function formatAge(days: number): string {
  const rounded = Math.max(0, Math.floor(days));
  if (rounded < 60) return `${rounded} day${rounded === 1 ? '' : 's'}`;
  if (rounded < 730) return `${Math.round(rounded / 30.44)} months`;
  return `${(rounded / 365.25).toFixed(1)} years`;
}

export function groupBy<T, K>(items: Iterable<T>, key: (item: T) => K): Map<K, T[]> {
  const groups = new Map<K, T[]>();
  for (const item of items) {
    const k = key(item);
    const group = groups.get(k);
    if (group) group.push(item);
    else groups.set(k, [item]);
  }
  return groups;
}
