import { fromUtf8, randomBytes, toHex, utf8 } from './bytes';
import { sha256 } from './crypto';
import type { Answer } from './relay';
import type { FileStat, FileStore, History, Version } from './store';
import { merge3 } from './merge3';
import { type Versions, bump, compare, merge, total } from './versions';

// Every device keeps, per file, the hash of its content and a version vector,
// and pulls from the others what they changed since it last asked. Nothing is
// ever pushed: a peer can offer a version, but only the device itself decides
// to take it. Two versions neither of which saw the other are a conflict, and
// both survive: the one every device picks the same way stays in place, the
// other lands next to it as a copy.

export interface Entry {
  /** SHA-256 of the content in hex, null for a deleted file. */
  hash: string | null;
  size: number;
  /** When this version was made, in milliseconds. */
  mtime: number;
  versions: Versions;
  /** This device's sequence number for the last change to the entry. */
  seq: number;
  /** The name of the device that made this version. */
  by: string;
  /** On a deleted entry: where the file went, so a peer can move its copy. */
  renamedTo?: string;
  /** Hashes of the versions this one grew from, newest first, to find the common version of two edits. */
  bases?: string[];
}

export interface SyncState {
  /** Made with the state. A device that loses its state counts afresh under a new one. */
  replica: string;
  seq: number;
  entries: Record<string, Entry>;
  /** What this device last saw of each file on disk, to skip hashing it again. */
  seen: Record<string, { size: number; mtime: number }>;
  peers: Record<string, { replica: string; seq: number; name: string }>;
}

export interface Peer {
  id: string;
  name: string;
}

export interface Transport {
  peers(): Peer[];
  call(target: string, method: string, path: string, body?: Uint8Array): Promise<Answer>;
}

export interface Conflict {
  path: string;
  copy: string;
  kept: string;
  moved: string;
}

export interface IncomingCall {
  from: string;
  method: string;
  path: string;
  body: Uint8Array;
}

export interface EngineOptions {
  id: string;
  name: string;
  store: FileStore;
  /** Where earlier versions of notes are kept. Without it, edits made at the same time are never merged. */
  history?: History;
  transport: Transport;
  state?: SyncState;
  chunkBytes?: number;
  maxFileBytes?: number;
  /** Paths this device keeps to itself: it neither offers nor takes them. */
  skip?: (path: string) => boolean;
  onConflict?: (c: Conflict) => void;
  /** A conflict copy is gone, here or on a peer, so the conflict is settled. */
  onResolved?: (copy: string) => void;
  onPoke?: (from: string) => void;
  /** Fires after every change to the state, for the host to save it. */
  onState?: (state: SyncState) => void;
  log?: (line: string) => void;
}

interface Changes {
  replica: string;
  seq: number;
  name: string;
  more: boolean;
  entries: [string, Entry][];
}

const pageSize = 500;
const keptBases = 10;
const keptVersions = 50;
const groupedFor = 5 * 60_000;

export const mergeable = (path: string) => /\.(md|txt)$/i.test(path);
const isHash = (h: string) => /^[0-9a-f]{64}$/.test(h);
const strictUtf8 = new TextDecoder('utf-8', { fatal: true });

function textOf(data: Uint8Array): string | null {
  try {
    return strictUtf8.decode(data);
  } catch {
    return null;
  }
}

export function newState(): SyncState {
  return { replica: toHex(randomBytes(8)), seq: 0, entries: {}, seen: {}, peers: {} };
}

export function hashOf(data: Uint8Array): string {
  return toHex(sha256(data));
}

/** Where the version that loses a conflict goes, the same name on every device. */
export function conflictPath(path: string, loser: Entry): string {
  const slash = path.lastIndexOf('/');
  const dot = path.lastIndexOf('.');
  const ext = dot > slash + 1 ? path.slice(dot) : '';
  const by = loser.by.replace(/[\\/:*?"<>|#^[\]]/g, '-').trim() || 'device';
  return `${path.slice(0, path.length - ext.length)} (conflict ${by} ${(loser.hash ?? '').slice(0, 6)})${ext}`;
}

/** The note a conflict copy belongs to, read back from the name conflictPath gave it. */
export function conflictOf(copy: string, hash: string): { path: string; moved: string } | null {
  const m = /^(.*) \(conflict (.+) ([0-9a-f]{6})\)((?:\.[^./ ]+)?)$/.exec(copy);
  if (!m) return null;
  const [, stem = '', moved = '', short = '', ext = ''] = m;
  return hash.startsWith(short) ? { path: stem + ext, moved } : null;
}

const json = (v: unknown): Answer => ({ status: 200, body: utf8(JSON.stringify(v)) });

export class SyncEngine {
  readonly state: SyncState;
  private readonly opts: EngineOptions;
  private readonly chunkBytes: number;
  private readonly maxFileBytes: number;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(opts: EngineOptions) {
    this.opts = opts;
    this.state = opts.state ?? newState();
    this.chunkBytes = opts.chunkBytes ?? 4 << 20;
    this.maxFileBytes = opts.maxFileBytes ?? 100 << 20;
  }

  /** Runs fn after everything queued before it, so no two changes interleave. */
  private locked<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private log(line: string): void {
    this.opts.log?.(line);
  }

  private changed(): void {
    this.opts.onState?.(this.state);
  }

  /** Records every edit, new file and deletion made while the engine was not watching. */
  scan(): Promise<void> {
    return this.locked(async () => {
      const files = await this.opts.store.list();
      const present = new Set<string>();
      for (const f of files) {
        present.add(f.path);
        await this.refresh(f.path, f);
      }
      for (const [path, e] of Object.entries(this.state.entries)) {
        if (e.hash !== null && !present.has(path) && !this.skipped(path)) this.recordDeleted(path);
      }
    });
  }

  private skipped(path: string): boolean {
    return this.opts.skip?.(path) ?? false;
  }

  /** Asks every peer for everything again, for what a changed skip list lets in. */
  pullAgain(): void {
    this.state.peers = {};
    this.changed();
  }

  localChanged(path: string): Promise<void> {
    return this.locked(() => this.refresh(path));
  }

  localDeleted(path: string): Promise<void> {
    return this.locked(() => this.refresh(path));
  }

  localRenamed(from: string, to: string): Promise<void> {
    return this.locked(async () => {
      const moved = !this.skipped(from) && !(await this.opts.store.exists(from));
      if (moved) await this.moveVersions(from, to);
      await this.refresh(to);
      if (moved) this.recordDeleted(from, this.skipped(to) ? undefined : to);
    });
  }

  /** The versions of path this device has kept, newest first. */
  async versions(path: string): Promise<Version[]> {
    return (await this.opts.history?.versions(path)) ?? [];
  }

  async versionData(hash: string): Promise<Uint8Array | null> {
    return (await this.opts.history?.get(hash)) ?? null;
  }

  /** Puts an older version back as a new edit, which then reaches the others like any other. */
  async restore(path: string, hash: string): Promise<void> {
    const data = await this.versionData(hash);
    if (!data) throw new Error(`no stored version ${hash.slice(0, 8)} of ${path}`);
    await this.locked(async () => {
      await this.opts.store.write(path, data);
      await this.remember(path, hash, data, this.opts.name, true);
      await this.refresh(path);
    });
  }

  /** Drops stored content that no version list and no merge base refers to any more. */
  pruneHistory(): Promise<void> {
    return this.locked(async () => {
      const { history } = this.opts;
      if (!history) return;
      const keep = new Set<string>();
      for (const [path, e] of Object.entries(this.state.entries)) {
        if (e.hash) keep.add(e.hash);
        for (const h of e.bases ?? []) keep.add(h);
        for (const v of await history.versions(path)) keep.add(v.hash);
      }
      await history.prune(keep);
    });
  }

  /** Brings what this device knows of path up to the file on disk. */
  private async refresh(path: string, stat?: FileStat): Promise<void> {
    if (this.skipped(path)) return;
    const entry = this.state.entries[path];
    const seen = this.state.seen[path];
    if (!stat && !(await this.opts.store.exists(path))) {
      if (entry && entry.hash !== null) this.recordDeleted(path);
      return;
    }
    if (stat && entry?.hash != null && seen && seen.size === stat.size && seen.mtime === stat.mtime) return;
    const data = await this.opts.store.read(path);
    await this.recordContent(path, data, stat);
  }

  private async recordContent(path: string, data: Uint8Array, stat?: FileStat): Promise<void> {
    const hash = hashOf(data);
    if (stat) this.state.seen[path] = { size: stat.size, mtime: stat.mtime };
    const old = this.state.entries[path];
    if (old?.hash === hash) return;
    await this.remember(path, hash, data, this.opts.name);
    this.state.entries[path] = {
      hash,
      size: data.length,
      mtime: Date.now(),
      versions: bump(old?.versions ?? {}, this.state.replica),
      seq: ++this.state.seq,
      by: this.opts.name,
      bases: old?.hash ? [old.hash, ...(old.bases ?? [])].slice(0, keptBases) : (old?.bases ?? []),
    };
    this.changed();
  }

  // Obsidian saves every few seconds while someone types, so a device's quick saves replace its
  // newest version instead of each taking a place. The version they started from stays.
  private async remember(path: string, hash: string, data: Uint8Array, by: string, separate = false): Promise<void> {
    const { history } = this.opts;
    if (!history || !mergeable(path)) return;
    await history.put(hash, data);
    const versions = await history.versions(path);
    const [newest, before] = versions;
    if (newest?.hash === hash) return;
    const at = Date.now();
    const grouped =
      !separate && newest?.by === by && before !== undefined && at - newest.at < groupedFor && newest.at - before.at < groupedFor;
    await history.setVersions(path, [{ hash, at, by }, ...versions.slice(grouped ? 1 : 0)].slice(0, keptVersions));
  }

  private async moveVersions(from: string, to: string): Promise<void> {
    const { history } = this.opts;
    const versions = (await history?.versions(from)) ?? [];
    if (!history || versions.length === 0) return;
    await history.setVersions(to, versions);
    await history.setVersions(from, []);
  }

  private recordDeleted(path: string, renamedTo?: string): void {
    const old = this.state.entries[path];
    delete this.state.seen[path];
    if (!old || old.hash === null) return;
    this.settled(path, old.hash);
    this.state.entries[path] = {
      hash: null,
      size: 0,
      mtime: Date.now(),
      versions: bump(old.versions, this.state.replica),
      seq: ++this.state.seq,
      by: this.opts.name,
      ...(renamedTo ? { renamedTo } : {}),
    };
    this.changed();
  }

  private adopt(path: string, e: Entry, versions = e.versions): void {
    const old = this.state.entries[path];
    if (old?.hash && e.hash === null) this.settled(path, old.hash);
    const { renamedTo, ...rest } = e;
    this.state.entries[path] = { ...rest, versions, seq: ++this.state.seq, ...(renamedTo && e.hash === null ? { renamedTo } : {}) };
    delete this.state.seen[path];
    this.changed();
  }

  private settled(path: string, hash: string): void {
    if (conflictOf(path, hash)) this.opts.onResolved?.(path);
  }

  /** Answers a peer's call. Every call only reads; nothing a peer sends changes this device. */
  async serve(call: IncomingCall): Promise<Answer> {
    // An http base, because WebViews before Chromium 130 refuse to resolve against an unknown scheme.
    const url = new URL(call.path, 'http://peer');
    const q = url.searchParams;
    if (call.method === 'GET' && url.pathname === '/sync/changes') {
      const since = q.get('replica') === this.state.replica ? Number(q.get('since') ?? 0) : 0;
      const newer = Object.entries(this.state.entries)
        .filter(([, e]) => e.seq > since)
        .sort((x, y) => x[1].seq - y[1].seq);
      const page = newer.slice(0, pageSize);
      const more = newer.length > pageSize;
      const changes: Changes = { replica: this.state.replica, seq: more ? page[page.length - 1]![1].seq : this.state.seq, name: this.opts.name, more, entries: page };
      return json(changes);
    }
    if (call.method === 'GET' && url.pathname === '/sync/file') {
      const path = q.get('path') ?? '';
      const e = this.state.entries[path];
      if (!e || e.hash === null || e.hash !== q.get('hash')) return { status: 409, body: new Uint8Array() };
      const data = await this.opts.store.read(path);
      const offset = Number(q.get('offset') ?? 0);
      return { status: 200, body: data.subarray(offset, offset + Number(q.get('length') ?? data.length)) };
    }
    if (call.method === 'POST' && url.pathname === '/sync/poke') {
      this.opts.onPoke?.(call.from);
      return { status: 204, body: new Uint8Array() };
    }
    return { status: 404, body: new Uint8Array() };
  }

  /** Tells every peer this device has something new, so they pull without waiting. */
  async pokeAll(): Promise<void> {
    await Promise.allSettled(this.opts.transport.peers().map((p) => this.opts.transport.call(p.id, 'POST', '/sync/poke')));
  }

  async syncAll(): Promise<void> {
    for (const p of this.opts.transport.peers()) {
      try {
        await this.pullFrom(p.id);
      } catch (e) {
        this.log(`pulling from ${p.name} failed: ${(e as Error).message}`);
      }
    }
  }

  pullFrom(peer: string): Promise<void> {
    return this.locked(async () => {
      for (;;) {
        const known = this.state.peers[peer];
        const q = new URLSearchParams({ since: String(known?.seq ?? 0), replica: known?.replica ?? '' });
        const res = await this.opts.transport.call(peer, 'GET', `/sync/changes?${q}`);
        if (res.status !== 200) throw new Error(`changes answered ${res.status}`);
        const changes = JSON.parse(fromUtf8(res.body)) as Changes;
        await this.apply(peer, changes.entries);
        this.state.peers[peer] = { replica: changes.replica, seq: changes.seq, name: changes.name };
        this.changed();
        if (!changes.more) return;
      }
    });
  }

  private async apply(peer: string, entries: [string, Entry][]): Promise<void> {
    const remote = new Map(entries);
    const done = new Set<string>();
    for (const [from, r] of entries) {
      if (r.hash === null && r.renamedTo && !this.skipped(from) && !this.skipped(r.renamedTo) && (await this.applyRename(from, r, remote.get(r.renamedTo)))) {
        done.add(from).add(r.renamedTo);
      }
    }
    const arrived: string[] = [];
    for (const [path, r] of entries) {
      if (done.has(path) || this.skipped(path)) continue;
      try {
        if (await this.applyOne(peer, path, r)) arrived.push(path);
      } catch (e) {
        this.log(`${path}: ${(e as Error).message}`);
      }
    }
    // A copy another device made is a conflict here too, or only that device would list it.
    for (const copy of arrived) {
      const c = conflictOf(copy, this.state.entries[copy]?.hash ?? '');
      const kept = c && this.state.entries[c.path];
      if (c && kept?.hash) this.opts.onConflict?.({ path: c.path, copy, kept: kept.by, moved: c.moved });
    }
  }

  /** Moves the local file when a peer renamed it and nothing here changed it since. */
  private async applyRename(from: string, gone: Entry, moved: Entry | undefined): Promise<boolean> {
    const to = gone.renamedTo!;
    if (!moved || moved.hash === null) return false;
    await this.refresh(from);
    await this.refresh(to);
    const local = this.state.entries[from];
    const there = this.state.entries[to];
    if (!local || local.hash !== moved.hash || compare(gone.versions, local.versions) !== 'after') return false;
    if (there && there.hash !== null) return false;
    await this.opts.store.rename(from, to);
    await this.moveVersions(from, to);
    this.adopt(from, gone);
    this.adopt(to, moved, merge(moved.versions, there?.versions ?? {}));
    return true;
  }

  private async applyOne(peer: string, path: string, r: Entry): Promise<boolean> {
    const { store } = this.opts;
    await this.refresh(path);
    const l = this.state.entries[path];
    if (!l) {
      if (r.hash !== null) await store.write(path, await this.take(peer, path, r));
      this.adopt(path, r);
      return r.hash !== null;
    }
    const order = compare(r.versions, l.versions);
    if (order === 'equal' || order === 'before') return false;
    if (order === 'after') {
      if (r.hash === null) {
        if (await store.exists(path)) await store.remove(path);
      } else if (r.hash !== l.hash) {
        await store.write(path, await this.take(peer, path, r));
      }
      this.adopt(path, r);
      return false;
    }
    const versions = merge(l.versions, r.versions);
    if (r.hash === l.hash) {
      this.adopt(path, l, versions);
      return false;
    }
    // An edit beats a deletion, whichever side made it.
    if (r.hash === null) {
      this.adopt(path, l, versions);
      return false;
    }
    if (l.hash === null) {
      await store.write(path, await this.take(peer, path, r));
      this.adopt(path, r, versions);
      return false;
    }
    await this.conflict(peer, path, l, r, versions);
    return false;
  }

  private async conflict(peer: string, path: string, l: Entry, r: Entry, versions: Versions): Promise<void> {
    const { store } = this.opts;
    // Every device has to keep the same version in place, or each would make a copy of the other's.
    const remoteWins = total(r.versions) !== total(l.versions) ? total(r.versions) > total(l.versions) : r.hash! < l.hash!;
    const [winner, loser] = remoteWins ? [r, l] : [l, r];
    const copy = conflictPath(path, loser);
    const remoteData = await this.take(peer, path, r);
    if (await this.merged(path, l, r, remoteData, versions)) return;
    if (remoteWins) {
      const localData = await store.read(path);
      await store.write(copy, localData);
      await store.write(path, remoteData);
    } else {
      await store.write(copy, remoteData);
    }
    this.adopt(path, winner, versions);
    await this.refresh(copy);
    this.log(`conflict in ${path}: kept ${winner.by}'s version, ${loser.by}'s is in ${copy}`);
    this.opts.onConflict?.({ path, copy, kept: winner.by, moved: loser.by });
  }

  /**
   * Merges two edits made apart into one version when they changed different
   * lines. Both devices arrive at the same bytes, so the versions they make
   * meet as equal and settle.
   */
  private async merged(path: string, l: Entry, r: Entry, remoteData: Uint8Array, versions: Versions): Promise<boolean> {
    const { history, store } = this.opts;
    if (!history || !mergeable(path)) return false;
    // Bases come from peers and name files in the history, so only a hash counts.
    const common = (l.bases ?? []).find((h) => isHash(h) && (r.bases ?? []).includes(h));
    const base = common ? await history.get(common) : null;
    if (!base) return false;
    const [b, ours, theirs] = [base, await store.read(path), remoteData].map(textOf);
    if (b == null || ours == null || theirs == null) return false;
    const text = merge3(b, ours, theirs);
    if (text === null) return false;
    const data = utf8(text);
    const hash = hashOf(data);
    await store.write(path, data);
    await this.remember(path, hash, data, this.opts.name);
    this.state.entries[path] = {
      hash,
      size: data.length,
      mtime: Date.now(),
      versions: bump(versions, this.state.replica),
      seq: ++this.state.seq,
      by: this.opts.name,
      bases: [l.hash!, r.hash!].sort(),
    };
    delete this.state.seen[path];
    this.changed();
    this.log(`merged edits to ${path} from ${l.by} and ${r.by}`);
    return true;
  }

  /** Fetches a version from a peer and keeps it for later merges. */
  private async take(peer: string, path: string, r: Entry): Promise<Uint8Array> {
    const data = await this.fetch(peer, path, r);
    await this.remember(path, r.hash!, data, r.by);
    return data;
  }

  private async fetch(peer: string, path: string, r: Entry): Promise<Uint8Array> {
    if (r.size > this.maxFileBytes) throw new Error(`skipped, ${r.size} bytes is more than the limit`);
    const data = new Uint8Array(r.size);
    let offset = 0;
    do {
      const q = new URLSearchParams({ path, hash: r.hash!, offset: String(offset), length: String(this.chunkBytes) });
      const res = await this.opts.transport.call(peer, 'GET', `/sync/file?${q}`);
      if (res.status === 409) throw new Error('changed on the other device meanwhile, it comes with the next pull');
      if (res.status !== 200) throw new Error(`file answered ${res.status}`);
      if (offset + res.body.length > r.size) throw new Error('the file came larger than announced');
      data.set(res.body, offset);
      offset += res.body.length;
      if (res.body.length === 0) break;
    } while (offset < r.size);
    if (hashOf(data) !== r.hash) throw new Error('the file did not match its hash');
    return data;
  }
}
