/** A version vector: how many changes each replica made to one file. */
export type Versions = Record<string, number>;

export type Order = 'equal' | 'before' | 'after' | 'concurrent';

/** Where a stands against b: before means b has seen everything a has. */
export function compare(a: Versions, b: Versions): Order {
  let less = false;
  let more = false;
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    const x = a[k] ?? 0;
    const y = b[k] ?? 0;
    if (x < y) less = true;
    if (x > y) more = true;
  }
  if (less && more) return 'concurrent';
  if (less) return 'before';
  if (more) return 'after';
  return 'equal';
}

export function merge(a: Versions, b: Versions): Versions {
  const out: Versions = { ...a };
  for (const [k, n] of Object.entries(b)) out[k] = Math.max(out[k] ?? 0, n);
  return out;
}

export function bump(v: Versions, replica: string): Versions {
  return { ...v, [replica]: (v[replica] ?? 0) + 1 };
}

export const total = (v: Versions): number => Object.values(v).reduce((n, x) => n + x, 0);
