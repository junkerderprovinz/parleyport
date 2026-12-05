// A line-based three-way merge for notes two devices changed at the same time.
// Each side's changes against the common version become hunks, and hunks of the
// two sides that overlap count as a clash. Then there is no merge, and the
// engine keeps both versions. Without a clash the result does not
// depend on which side comes first, so every device merges to the same bytes.

interface Hunk {
  /** The lines of the common version it replaces, from start up to end. */
  start: number;
  end: number;
  lines: string[];
}

// Above this many cells the middle of a diff is taken as one hunk, which can
// only cost a merge, never make a wrong one.
const maxCells = 4_000_000;

const linesOf = (text: string): string[] => text.split(/(?<=\n)/).filter((l) => l !== '');

function hunks(base: string[], side: string[]): Hunk[] {
  let pre = 0;
  while (pre < base.length && pre < side.length && base[pre] === side[pre]) pre++;
  let post = 0;
  while (post < base.length - pre && post < side.length - pre && base[base.length - 1 - post] === side[side.length - 1 - post]) post++;
  const b = base.slice(pre, base.length - post);
  const s = side.slice(pre, side.length - post);
  if (b.length === 0 && s.length === 0) return [];
  if (b.length * s.length > maxCells) return [{ start: pre, end: pre + b.length, lines: s }];

  // Longest common subsequence, then the runs between its matches.
  const n = b.length;
  const m = s.length;
  const lcs = new Uint32Array((n + 1) * (m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i * (m + 1) + j] = b[i] === s[j] ? lcs[(i + 1) * (m + 1) + j + 1]! + 1 : Math.max(lcs[(i + 1) * (m + 1) + j]!, lcs[i * (m + 1) + j + 1]!);
    }
  }
  const out: Hunk[] = [];
  let i = 0;
  let j = 0;
  let open: Hunk | null = null;
  const close = () => {
    if (open) out.push(open);
    open = null;
  };
  while (i < n || j < m) {
    if (i < n && j < m && b[i] === s[j]) {
      close();
      i++;
      j++;
    } else if (j < m && (i === n || lcs[i * (m + 1) + j + 1]! >= lcs[(i + 1) * (m + 1) + j]!)) {
      open ??= { start: pre + i, end: pre + i, lines: [] };
      open.lines.push(s[j++]!);
    } else {
      open ??= { start: pre + i, end: pre + i, lines: [] };
      open.end = pre + ++i;
    }
  }
  close();
  return out;
}

const same = (x: Hunk, y: Hunk) => x.start === y.start && x.end === y.end && x.lines.join('') === y.lines.join('');

/** Merges ours and theirs against base, or returns null when their changes clash. */
export function merge3(base: string, ours: string, theirs: string): string | null {
  const b = linesOf(base);
  const a = hunks(b, linesOf(ours));
  const t = hunks(b, linesOf(theirs));
  const all = [...a.map((h) => ({ h, side: 0 })), ...t.map((h) => ({ h, side: 1 }))].sort((x, y) => x.h.start - y.h.start || x.h.end - y.h.end);

  const picked: Hunk[] = [];
  for (let k = 0; k < all.length; ) {
    // A group of hunks that overlap, followed to its end. Neighbouring changes
    // stay apart, but an added line next to another change has no clear place.
    let end = all[k]!.h.end;
    let endsEmpty = all[k]!.h.start === end;
    let last = k + 1;
    for (; last < all.length; last++) {
      const h = all[last]!.h;
      if (!(h.start < end || (h.start === end && (endsEmpty || h.start === h.end)))) break;
      if (h.end > end) {
        end = h.end;
        endsEmpty = false;
      } else if (h.end === end && h.start === h.end) {
        endsEmpty = true;
      }
    }
    const group = all.slice(k, last);
    const sides = new Set(group.map((g) => g.side));
    if (sides.size === 1) {
      picked.push(...group.map((g) => g.h));
    } else if (group.length === 2 && same(group[0]!.h, group[1]!.h)) {
      picked.push(group[0]!.h);
    } else {
      return null;
    }
    k = last;
  }

  const out: string[] = [];
  let at = 0;
  for (const h of picked) {
    out.push(...b.slice(at, h.start), ...h.lines);
    at = h.end;
  }
  out.push(...b.slice(at));
  return out.join('');
}
