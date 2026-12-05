import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fromUtf8, utf8 } from '../src/sync/bytes';
import { type Conflict, SyncEngine } from '../src/sync/engine';
import { MemoryHistory, MemoryStore } from '../src/sync/memoryStore';
import type { Answer } from '../src/sync/relay';

// Engines linked straight to each other: what one serves is what the other's
// call returns, the way the relay passes it on.

interface Device {
  engine: SyncEngine;
  store: MemoryStore;
  history: MemoryHistory;
  calls: string[];
  conflicts: Conflict[];
  resolved: string[];
}

function network() {
  const devices = new Map<string, Device>();
  const links = new Map<string, Set<string>>();
  function add(id: string, opts: { chunkBytes?: number; skip?: (path: string) => boolean } = {}): Device {
    const store = new MemoryStore();
    const history = new MemoryHistory();
    const calls: string[] = [];
    const conflicts: Conflict[] = [];
    const resolved: string[] = [];
    const engine = new SyncEngine({
      id,
      name: id.toUpperCase(),
      store,
      history,
      chunkBytes: opts.chunkBytes,
      skip: opts.skip,
      transport: {
        peers: () => [...(links.get(id) ?? [])].map((p) => ({ id: p, name: p.toUpperCase() })),
        call: async (target, method, path, body): Promise<Answer> => {
          if (!links.get(id)?.has(target)) throw new Error('not connected');
          calls.push(path);
          return devices.get(target)!.engine.serve({ from: id, method, path, body: body ?? new Uint8Array() });
        },
      },
      onConflict: (c) => conflicts.push(c),
      onResolved: (copy) => resolved.push(copy),
    });
    const d = { engine, store, history, calls, conflicts, resolved };
    devices.set(id, d);
    return d;
  }
  function link(a: string, b: string) {
    for (const [x, y] of [[a, b], [b, a]] as const) {
      if (!links.has(x)) links.set(x, new Set());
      links.get(x)!.add(y);
    }
  }
  function unlink(a: string, b: string) {
    links.get(a)?.delete(b);
    links.get(b)?.delete(a);
  }
  return { add, link, unlink };
}

async function write(d: Device, path: string, text: string | Uint8Array) {
  await d.store.write(path, typeof text === 'string' ? utf8(text) : text);
  await d.engine.localChanged(path);
}

const text = async (d: Device, path: string) => fromUtf8(await d.store.read(path));

function pair() {
  const net = network();
  const a = net.add('a');
  const b = net.add('b');
  net.link('a', 'b');
  return { net, a, b };
}

describe('sync between two devices', () => {
  it('brings a new note to the other device', async () => {
    const { a, b } = pair();
    await write(a, 'Projekte/Plan.md', '# Plan');
    await b.engine.pullFrom('a');
    expect(await text(b, 'Projekte/Plan.md')).toBe('# Plan');
  });

  it('carries an edit', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'eins');
    await b.engine.pullFrom('a');
    await write(a, 'n.md', 'zwei');
    await b.engine.pullFrom('a');
    expect(await text(b, 'n.md')).toBe('zwei');
  });

  it('only asks for what changed since the last pull', async () => {
    const { a, b } = pair();
    await write(a, 'x.md', 'x');
    await write(a, 'y.md', 'y');
    await b.engine.pullFrom('a');
    b.calls.length = 0;
    await write(a, 'y.md', 'y2');
    await b.engine.pullFrom('a');
    expect(b.calls.filter((c) => c.startsWith('/sync/file')).length).toBe(1);
  });

  it('deletes a note deleted on the other device', async () => {
    const { a, b } = pair();
    await write(a, 'weg.md', 'bald weg');
    await b.engine.pullFrom('a');
    await a.store.remove('weg.md');
    await a.engine.localDeleted('weg.md');
    await b.engine.pullFrom('a');
    expect(await b.store.exists('weg.md')).toBe(false);
  });

  it('renames without fetching the note again', async () => {
    const { a, b } = pair();
    await write(a, 'alt.md', 'Inhalt');
    await b.engine.pullFrom('a');
    await a.store.rename('alt.md', 'Ordner/neu.md');
    await a.engine.localRenamed('alt.md', 'Ordner/neu.md');
    b.calls.length = 0;
    await b.engine.pullFrom('a');
    expect(await b.store.exists('alt.md')).toBe(false);
    expect(await text(b, 'Ordner/neu.md')).toBe('Inhalt');
    expect(b.calls.some((c) => c.startsWith('/sync/file'))).toBe(false);
  });

  it('carries an attachment in chunks, byte for byte', async () => {
    const net = network();
    const a = net.add('a');
    const b = net.add('b', { chunkBytes: 1 << 20 });
    net.link('a', 'b');
    const image = new Uint8Array(3 * (1 << 20) + 17).map((_, i) => (i * 7) % 256);
    await write(a, 'Anhänge/Foto.png', image);
    await b.engine.pullFrom('a');
    expect(await b.store.read('Anhänge/Foto.png')).toEqual(image);
    expect(b.calls.filter((c) => c.startsWith('/sync/file')).length).toBe(4);
  });

  it('finds edits and deletions made while it was not running', async () => {
    const { a, b } = pair();
    await write(a, 'offen.md', 'eins');
    await write(a, 'gelöscht.md', 'zwei');
    await b.engine.pullFrom('a');
    await a.store.write('offen.md', utf8('eins, offline geändert'));
    await a.store.remove('gelöscht.md');
    await a.store.write('neu.md', utf8('offline angelegt'));
    await a.engine.scan();
    await b.engine.pullFrom('a');
    expect(await text(b, 'offen.md')).toBe('eins, offline geändert');
    expect(await b.store.exists('gelöscht.md')).toBe(false);
    expect(await text(b, 'neu.md')).toBe('offline angelegt');
  });

  it('starts over when the other device lost its state', async () => {
    const net = network();
    const a = net.add('a');
    const b = net.add('b');
    net.link('a', 'b');
    for (const n of ['1', '2', '3', '1']) await write(a, 'eins.md', n);
    await b.engine.pullFrom('a');
    const a2 = net.add('a');
    await a2.store.write('eins.md', utf8('1'));
    await a2.store.write('zwei.md', utf8('2'));
    await a2.engine.scan();
    await b.engine.pullFrom('a');
    expect(await text(b, 'zwei.md')).toBe('2');
  });
});

describe('concurrent edits', () => {
  it('keeps both versions and agrees on which stays in place', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'Basis');
    await b.engine.pullFrom('a');
    await write(a, 'n.md', 'Fassung von A');
    await write(b, 'n.md', 'Fassung von B');
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    await a.engine.pullFrom('b');
    const main = await text(a, 'n.md');
    expect(await text(b, 'n.md')).toBe(main);
    expect(a.store.paths()).toEqual(b.store.paths());
    const copy = a.store.paths().find((p) => p.includes('(conflict'))!;
    expect(copy).toBeDefined();
    expect([main, await text(a, copy)].sort()).toEqual(['Fassung von A', 'Fassung von B']);
    expect(a.conflicts.length + b.conflicts.length).toBeGreaterThan(0);
  });

  it('lists the conflict on the device that only received the copy', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'Basis');
    await b.engine.pullFrom('a');
    await write(a, 'n.md', 'Fassung von A');
    await write(b, 'n.md', 'Fassung von B');
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    expect(a.conflicts).toHaveLength(1);
    expect(b.conflicts).toEqual(a.conflicts);
  });

  it('clears the conflict everywhere once one device lets the copy go', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'Basis');
    await b.engine.pullFrom('a');
    await write(a, 'n.md', 'Fassung von A');
    await write(b, 'n.md', 'Fassung von B');
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    const copy = a.conflicts[0]!.copy;
    await a.store.remove(copy);
    await a.engine.localDeleted(copy);
    await b.engine.pullFrom('a');
    expect(b.store.paths()).not.toContain(copy);
    expect(a.resolved).toEqual([copy]);
    expect(b.resolved).toEqual([copy]);
  });

  it('lists a conflict that happened before the device joined', async () => {
    const net = network();
    const a = net.add('a');
    const b = net.add('b');
    const late = net.add('late');
    net.link('a', 'b');
    await write(a, 'Liste.md', 'Basis');
    await b.engine.pullFrom('a');
    await write(a, 'Liste.md', 'A');
    await write(b, 'Liste.md', 'B');
    await a.engine.pullFrom('b');
    net.link('late', 'a');
    await late.engine.pullFrom('a');
    expect(late.conflicts).toEqual(a.conflicts);
    expect(late.conflicts[0]?.path).toBe('Liste.md');
  });

  it('converges when both resolve the same conflict at once', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'Basis');
    await b.engine.pullFrom('a');
    await write(a, 'n.md', 'A');
    await write(b, 'n.md', 'B');
    await Promise.all([a.engine.pullFrom('b'), b.engine.pullFrom('a')]);
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    expect(a.store.paths()).toEqual(b.store.paths());
    expect(a.store.paths().filter((p) => p.includes('(conflict')).length).toBe(1);
    for (const p of a.store.paths()) expect(await text(a, p)).toBe(await text(b, p));
  });

  it('keeps an edit that meets a deletion', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'Basis');
    await b.engine.pullFrom('a');
    await a.store.remove('n.md');
    await a.engine.localDeleted('n.md');
    await write(b, 'n.md', 'noch gebraucht');
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    expect(await text(a, 'n.md')).toBe('noch gebraucht');
    expect(await text(b, 'n.md')).toBe('noch gebraucht');
  });

  it('keeps an edit that meets a deletion when both pull at once', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'Basis');
    await b.engine.pullFrom('a');
    await a.store.remove('n.md');
    await a.engine.localDeleted('n.md');
    await write(b, 'n.md', 'noch gebraucht');
    await Promise.all([a.engine.pullFrom('b'), b.engine.pullFrom('a')]);
    expect(await text(a, 'n.md')).toBe('noch gebraucht');
    expect(await text(b, 'n.md')).toBe('noch gebraucht');
  });

  it('never overwrites an edit it has not recorded yet', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'Basis');
    await b.engine.pullFrom('a');
    await write(a, 'n.md', 'von A');
    await b.store.write('n.md', utf8('von B, noch nicht gemeldet'));
    await b.engine.pullFrom('a');
    const all = await Promise.all(b.store.paths().map((p) => text(b, p)));
    expect(all).toContain('von A');
    expect(all).toContain('von B, noch nicht gemeldet');
  });
});

describe('concurrent edits to different lines', () => {
  const week = '# Woche\n\nMontag\nDienstag\nMittwoch\n';

  async function split(path = 'w.md') {
    const { net, a, b } = pair();
    await write(a, path, week);
    await b.engine.pullFrom('a');
    return { net, a, b };
  }

  it('merges them into one note on both devices', async () => {
    const { a, b } = await split();
    await write(a, 'w.md', week.replace('Montag', 'Montag: Arzt'));
    await write(b, 'w.md', week.replace('Mittwoch', 'Mittwoch: Kino'));
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    const merged = week.replace('Montag', 'Montag: Arzt').replace('Mittwoch', 'Mittwoch: Kino');
    expect(await text(a, 'w.md')).toBe(merged);
    expect(await text(b, 'w.md')).toBe(merged);
    expect(a.store.paths()).toEqual(['w.md']);
    expect(b.store.paths()).toEqual(['w.md']);
    expect([...a.conflicts, ...b.conflicts]).toEqual([]);
  });

  it('settles when both devices merge at once', async () => {
    const { a, b } = await split();
    await write(a, 'w.md', week.replace('Montag', 'Montag: Arzt'));
    await write(b, 'w.md', week.replace('Mittwoch', 'Mittwoch: Kino'));
    await Promise.all([a.engine.pullFrom('b'), b.engine.pullFrom('a')]);
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    const seq = a.engine.state.entries['w.md']!.seq;
    await a.engine.pullFrom('b');
    expect(a.engine.state.entries['w.md']!.seq).toBe(seq);
    expect(await text(a, 'w.md')).toBe(await text(b, 'w.md'));
    expect(a.store.paths()).toEqual(['w.md']);
  });

  it('merges when one side edited twice in between', async () => {
    const { a, b } = await split();
    await write(a, 'w.md', week.replace('Montag', 'Montag: Arzt'));
    await write(a, 'w.md', week.replace('Montag', 'Montag: Arzt').replace('Dienstag', 'Dienstag: Sport'));
    await write(b, 'w.md', week.replace('Mittwoch', 'Mittwoch: Kino'));
    await b.engine.pullFrom('a');
    await a.engine.pullFrom('b');
    const merged = '# Woche\n\nMontag: Arzt\nDienstag: Sport\nMittwoch: Kino\n';
    expect(await text(a, 'w.md')).toBe(merged);
    expect(await text(b, 'w.md')).toBe(merged);
  });

  it('merges again after a merge', async () => {
    const { a, b } = await split();
    await write(a, 'w.md', week.replace('Montag', 'Montag: Arzt'));
    await write(b, 'w.md', week.replace('Mittwoch', 'Mittwoch: Kino'));
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    const merged = await text(a, 'w.md');
    await write(a, 'w.md', merged.replace('# Woche', '# KW 49'));
    await write(b, 'w.md', merged.replace('Dienstag', 'Dienstag: Sport'));
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    expect(await text(a, 'w.md')).toBe('# KW 49\n\nMontag: Arzt\nDienstag: Sport\nMittwoch: Kino\n');
    expect(await text(b, 'w.md')).toBe(await text(a, 'w.md'));
  });

  it('keeps both versions of a file that is not a note', async () => {
    const { a, b } = await split('w.csv');
    await write(a, 'w.csv', week.replace('Montag', 'Montag: Arzt'));
    await write(b, 'w.csv', week.replace('Mittwoch', 'Mittwoch: Kino'));
    await a.engine.pullFrom('b');
    await b.engine.pullFrom('a');
    expect(a.store.paths().filter((p) => p.includes('(conflict'))).toHaveLength(1);
  });
});

describe('skipped folders', () => {
  it('leaves out what it skips, in both directions', async () => {
    const net = network();
    const a = net.add('a');
    const b = net.add('b', { skip: (p) => p.startsWith('Privat/') });
    net.link('a', 'b');
    await write(a, 'Privat/a.md', 'von A');
    await write(a, 'Plan.md', 'Plan');
    await write(b, 'Privat/b.md', 'von B');
    await b.engine.pullFrom('a');
    await a.engine.pullFrom('b');
    expect(b.store.paths()).toEqual(['Plan.md', 'Privat/b.md']);
    expect(a.store.paths()).toEqual(['Plan.md', 'Privat/a.md']);
  });

  it('fetches what it skipped once it no longer skips it', async () => {
    let skipping = true;
    const net = network();
    const a = net.add('a');
    const b = net.add('b', { skip: (p) => skipping && p.startsWith('Privat/') });
    net.link('a', 'b');
    await write(a, 'Privat/a.md', 'von A');
    await b.engine.pullFrom('a');
    skipping = false;
    b.engine.pullAgain();
    await b.engine.pullFrom('a');
    expect(await text(b, 'Privat/a.md')).toBe('von A');
  });
});

describe('version history', () => {
  const texts = async (d: Device, path: string) =>
    Promise.all((await d.engine.versions(path)).map(async (v) => `${fromUtf8((await d.engine.versionData(v.hash))!)} by ${v.by}`));
  const later = (minutes: number) => vi.setSystemTime(Date.now() + minutes * 60_000);
  beforeEach(() => vi.useFakeTimers({ toFake: ['Date'] }));
  afterEach(() => vi.useRealTimers());

  it('keeps every version of a note, newest first, with the device that wrote it', async () => {
    const { a, b } = pair();
    await write(a, 'Plan.md', 'eins');
    await b.engine.pullFrom('a');
    await write(a, 'Plan.md', 'zwei');
    await b.engine.pullFrom('a');
    await write(b, 'Plan.md', 'drei');
    expect(await texts(b, 'Plan.md')).toEqual(['drei by B', 'zwei by A', 'eins by A']);
  });

  it('restores an older version as a new change the others receive', async () => {
    const { a, b } = pair();
    await write(a, 'Plan.md', 'eins');
    await write(a, 'Plan.md', 'zwei');
    const [, first] = await a.engine.versions('Plan.md');
    await a.engine.restore('Plan.md', first!.hash);
    await b.engine.pullFrom('a');
    expect(await text(a, 'Plan.md')).toBe('eins');
    expect(await text(b, 'Plan.md')).toBe('eins');
    expect(await texts(a, 'Plan.md')).toEqual(['eins by A', 'zwei by A', 'eins by A']);
  });

  it('groups quick saves of one device into one version after the state before them', async () => {
    const { a } = pair();
    await write(a, 'Plan.md', 'eins');
    later(0.1);
    await write(a, 'Plan.md', 'zwei');
    later(0.1);
    await write(a, 'Plan.md', 'drei');
    expect(await texts(a, 'Plan.md')).toEqual(['drei by A', 'eins by A']);
  });

  it('starts a new version after five minutes of saving', async () => {
    const { a } = pair();
    await write(a, 'Plan.md', 'Fassung 0');
    for (let i = 1; i <= 7; i++) {
      later(1);
      await write(a, 'Plan.md', `Fassung ${i}`);
    }
    expect(await texts(a, 'Plan.md')).toEqual(['Fassung 7 by A', 'Fassung 5 by A', 'Fassung 0 by A']);
  });

  it('keeps fifty versions of a note', async () => {
    const { a } = pair();
    for (let i = 1; i <= 55; i++) {
      later(10);
      await write(a, 'Plan.md', `Fassung ${i}`);
    }
    const versions = await texts(a, 'Plan.md');
    expect(versions).toHaveLength(50);
    expect(versions[0]).toBe('Fassung 55 by A');
    expect(versions[49]).toBe('Fassung 6 by A');
  });

  it('takes the versions along when a note is renamed', async () => {
    const { a, b } = pair();
    await write(a, 'alt.md', 'eins');
    await write(a, 'alt.md', 'zwei');
    await b.engine.pullFrom('a');
    await a.store.rename('alt.md', 'neu.md');
    await a.engine.localRenamed('alt.md', 'neu.md');
    await b.engine.pullFrom('a');
    expect(await texts(a, 'neu.md')).toEqual(['zwei by A', 'eins by A']);
    expect(await texts(b, 'neu.md')).toEqual(['zwei by A']);
    expect(await a.engine.versions('alt.md')).toEqual([]);
  });

  it('keeps no versions of attachments', async () => {
    const { a } = pair();
    await write(a, 'Bild.png', new Uint8Array([1, 2, 3]));
    expect(await a.engine.versions('Bild.png')).toEqual([]);
  });

  it('clears out stored versions that nothing refers to any more', async () => {
    const { a } = pair();
    for (let i = 1; i <= 55; i++) {
      later(10);
      await write(a, 'Plan.md', `Fassung ${i}`);
    }
    await write(a, 'Weg.md', 'kurz da');
    await a.store.remove('Weg.md');
    await a.engine.localDeleted('Weg.md');
    const before = a.history.size();
    await a.engine.pruneHistory();
    expect(before - a.history.size()).toBe(5);
    expect(await texts(a, 'Weg.md')).toEqual(['kurz da by A']);
  });
});

describe('three devices', () => {
  it('passes a change on through a device in between', async () => {
    const net = network();
    const phone = net.add('phone');
    const hub = net.add('hub');
    const pc = net.add('pc');
    net.link('phone', 'hub');
    net.link('hub', 'pc');
    await write(phone, 'Unterwegs.md', 'vom Handy');
    await hub.engine.pullFrom('phone');
    await pc.engine.pullFrom('hub');
    expect(await text(pc, 'Unterwegs.md')).toBe('vom Handy');
  });

  it('pulls from every peer it can reach', async () => {
    const net = network();
    const a = net.add('a');
    const b = net.add('b');
    const c = net.add('c');
    net.link('a', 'b');
    net.link('a', 'c');
    await write(b, 'b.md', 'b');
    await write(c, 'c.md', 'c');
    await a.engine.syncAll();
    expect(a.store.paths()).toEqual(['b.md', 'c.md']);
  });
});

describe('older Android WebViews', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('still serves changes and files', async () => {
    const { a, b } = pair();
    await write(a, 'n.md', 'vom Handy');
    const Real = URL;
    vi.stubGlobal('URL', class extends Real {
      constructor(url: string | URL, base?: string | URL) {
        if (base !== undefined && !/^(https?|wss?|file|ftp):/.test(String(base))) throw new TypeError('Invalid URL');
        super(url, base);
      }
    });
    await b.engine.pullFrom('a');
    expect(await text(b, 'n.md')).toBe('vom Handy');
  });
});
