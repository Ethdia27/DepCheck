/** Adjacency in compressed sparse row form: neighbours of `n` are `targets[offsets[n]..offsets[n+1]]`. */
export interface Csr {
  offsets: Uint32Array;
  targets: Uint32Array;
  /** Index of the original edge behind each entry of `targets`. */
  edges: Uint32Array;
}

export function buildCsr(nodeCount: number, from: Uint32Array, to: Uint32Array): Csr {
  const offsets = new Uint32Array(nodeCount + 1);
  for (const node of from) offsets[node + 1]!++;
  for (let i = 0; i < nodeCount; i++) offsets[i + 1]! += offsets[i]!;
  const cursor = offsets.slice(0, nodeCount);
  const targets = new Uint32Array(from.length);
  const edges = new Uint32Array(from.length);
  for (let e = 0; e < from.length; e++) {
    const slot = cursor[from[e]!]!++;
    targets[slot] = to[e]!;
    edges[slot] = e;
  }
  return { offsets, targets, edges };
}

/** Breadth-first distances from several sources; -1 marks unreachable nodes. */
export function distances(
  csr: Csr,
  sources: Iterable<number>,
  allow?: (edge: number) => boolean,
): Int32Array {
  const distance = new Int32Array(csr.offsets.length - 1).fill(-1);
  const queue = new Uint32Array(distance.length);
  let tail = 0;
  for (const s of sources) {
    if (distance[s] === -1) {
      distance[s] = 0;
      queue[tail++] = s;
    }
  }
  for (let head = 0; head < tail; head++) {
    const node = queue[head]!;
    for (let i = csr.offsets[node]!; i < csr.offsets[node + 1]!; i++) {
      const next = csr.targets[i]!;
      if (distance[next] !== -1 || (allow && !allow(csr.edges[i]!))) continue;
      distance[next] = distance[node]! + 1;
      queue[tail++] = next;
    }
  }
  return distance;
}

export interface Components {
  /** Component of each node. Components are numbered in reverse topological order. */
  of: Uint32Array;
  count: number;
}

/** Tarjan's strongly connected components, iterative so deep graphs are safe. */
export function stronglyConnected(csr: Csr): Components {
  const n = csr.offsets.length - 1;
  const index = new Int32Array(n).fill(-1);
  const low = new Int32Array(n);
  const onStack = new Uint8Array(n);
  const of = new Uint32Array(n);
  const stack: number[] = [];
  const cursor = csr.offsets.slice(0, n);
  let counter = 0;
  let count = 0;
  for (let start = 0; start < n; start++) {
    if (index[start] !== -1) continue;
    const calls = [start];
    while (calls.length > 0) {
      const node = calls.at(-1)!;
      if (index[node] === -1) {
        index[node] = low[node] = counter++;
        stack.push(node);
        onStack[node] = 1;
      }
      let descended = false;
      while (cursor[node]! < csr.offsets[node + 1]!) {
        const next = csr.targets[cursor[node]!++]!;
        if (index[next] === -1) {
          calls.push(next);
          descended = true;
          break;
        }
        if (onStack[next]) low[node] = Math.min(low[node]!, index[next]!);
      }
      if (descended) continue;
      calls.pop();
      const parent = calls.at(-1);
      if (parent !== undefined) low[parent] = Math.min(low[parent]!, low[node]!);
      if (low[node] === index[node]) {
        for (;;) {
          const member = stack.pop()!;
          onStack[member] = 0;
          of[member] = count;
          if (member === node) break;
        }
        count++;
      }
    }
  }
  return { of, count };
}

function popcount(value: number): number {
  let v = value - ((value >>> 1) & 0x55555555);
  v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
  return Math.imul((v + (v >>> 4)) & 0x0f0f0f0f, 0x01010101) >>> 24;
}

/**
 * Number of distinct nodes reachable from every node, itself excluded.
 *
 * Works on the component DAG with bitsets, in blocks of target components so
 * that memory stays linear even for very large graphs.
 */
export function reachableCounts(csr: Csr, counts?: (node: number) => number): Uint32Array {
  const n = csr.offsets.length - 1;
  const { of, count } = stronglyConnected(csr);
  const weight = new Uint32Array(count);
  for (let i = 0; i < n; i++) weight[of[i]!]! += counts ? counts(i) : 1;

  // Component adjacency; a lower number is always further downstream.
  const from: number[] = [];
  const to: number[] = [];
  for (let node = 0; node < n; node++) {
    for (let i = csr.offsets[node]!; i < csr.offsets[node + 1]!; i++) {
      const target = of[csr.targets[i]!]!;
      if (target !== of[node]) {
        from.push(of[node]!);
        to.push(target);
      }
    }
  }
  const dag = buildCsr(count, Uint32Array.from(from), Uint32Array.from(to));
  const WORDS = 128;
  const BLOCK = WORDS * 32;
  const total = new Uint32Array(count);
  const bits = new Uint32Array(count * WORDS);
  for (let base = 0; base < count; base += BLOCK) {
    bits.fill(0, base * WORDS);
    // Nearly every component weighs one, which a population count handles.
    const ones = new Uint32Array(WORDS);
    const heavy: number[] = [];
    for (let c = base; c < Math.min(count, base + BLOCK); c++) {
      if (weight[c] === 1) ones[(c - base) >>> 5]! |= 1 << ((c - base) & 31);
      else if (weight[c]! > 1) heavy.push(c - base);
    }
    // Components below `base` cannot reach anything inside this block.
    for (let c = base; c < count; c++) {
      const row = c * WORDS;
      if (c < base + BLOCK) bits[row + ((c - base) >>> 5)]! |= 1 << ((c - base) & 31);
      for (let i = dag.offsets[c]!; i < dag.offsets[c + 1]!; i++) {
        const target = dag.targets[i]!;
        if (target < base) continue;
        const source = target * WORDS;
        for (let w = 0; w < WORDS; w++) bits[row + w]! |= bits[source + w]!;
      }
      let sum = 0;
      for (let w = 0; w < WORDS; w++) sum += popcount(bits[row + w]! & ones[w]!);
      for (const h of heavy) {
        if ((bits[row + (h >>> 5)]! >>> (h & 31)) & 1) sum += weight[base + h]!;
      }
      total[c]! += sum;
    }
  }
  const result = new Uint32Array(n);
  for (let i = 0; i < n; i++) result[i] = total[of[i]!]! - (counts ? counts(i) : 1);
  return result;
}

/**
 * Immediate dominators from `root` (Cooper, Harvey and Kennedy). Unreachable
 * nodes get -1. Node A dominates B when every route to B passes through A.
 */
export function dominators(forward: Csr, backward: Csr, root: number): Int32Array {
  const n = forward.offsets.length - 1;
  const order = new Int32Array(n).fill(-1);
  const postorder: number[] = [];
  const seen = new Uint8Array(n);
  const cursor = forward.offsets.slice(0, n);
  const stack = [root];
  seen[root] = 1;
  while (stack.length > 0) {
    const node = stack.at(-1)!;
    let descended = false;
    while (cursor[node]! < forward.offsets[node + 1]!) {
      const next = forward.targets[cursor[node]!++]!;
      if (!seen[next]) {
        seen[next] = 1;
        stack.push(next);
        descended = true;
        break;
      }
    }
    if (!descended) {
      stack.pop();
      order[node] = postorder.length;
      postorder.push(node);
    }
  }
  const idom = new Int32Array(n).fill(-1);
  idom[root] = root;
  const intersect = (a: number, b: number): number => {
    let x = a;
    let y = b;
    while (x !== y) {
      while (order[x]! < order[y]!) x = idom[x]!;
      while (order[y]! < order[x]!) y = idom[y]!;
    }
    return x;
  };
  for (let changed = true; changed; ) {
    changed = false;
    for (let i = postorder.length - 2; i >= 0; i--) {
      const node = postorder[i]!;
      let candidate = -1;
      for (let e = backward.offsets[node]!; e < backward.offsets[node + 1]!; e++) {
        const previous = backward.targets[e]!;
        if (idom[previous] === -1) continue;
        candidate = candidate === -1 ? previous : intersect(previous, candidate);
      }
      if (candidate !== idom[node]) {
        idom[node] = candidate;
        changed = true;
      }
    }
  }
  return idom;
}
