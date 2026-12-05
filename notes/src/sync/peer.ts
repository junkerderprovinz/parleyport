import { type GroupKeys, deriveKeys, memberFromSeed } from './crypto';
import { domain } from './name';
import { RelayClient, type Timers, defaultRelay } from './relay';
import { type Conflict, type SyncState, SyncEngine } from './engine';
import type { FileStore, History } from './store';

// One device in the group: the engine, the relay and the timing between them.
// The Obsidian plugin and the headless peer differ only in the store they hand
// in and in how they save the state.

export interface PeerOptions {
  relayUrl?: string;
  secret: Uint8Array;
  seed: Uint8Array;
  name: string;
  deployment: string;
  store: FileStore;
  timers: Timers;
  history?: History;
  state?: SyncState;
  maxFileBytes?: number;
  /** Paths that stay on this device. */
  skip?: (path: string) => boolean;
  onState?: (state: SyncState) => void;
  onConflict?: (c: Conflict) => void;
  onResolved?: (copy: string) => void;
  onStatus?: () => void;
  log?: (line: string) => void;
  /** How long local changes gather before the others hear of them. */
  pokeDelay?: number;
  /** How often to ask every peer, in case a poke got lost. */
  sweepEvery?: number;
}

export interface PeerStatus {
  connected: boolean;
  peers: { id: string; name: string; deployment?: string }[];
  lastSync: number | null;
  files: number;
}

export class SyncPeer {
  readonly engine: SyncEngine;
  readonly relay: RelayClient;
  readonly keys: GroupKeys;
  private readonly opts: PeerOptions;
  private lastSync: number | null = null;
  private pokeTimer: unknown = null;
  private sweepTimer: unknown = null;
  private readonly pulling = new Map<string, Promise<void>>();
  private readonly again = new Set<string>();
  private seen = new Set<string>();

  private constructor(opts: PeerOptions, engine: SyncEngine, relay: RelayClient, keys: GroupKeys) {
    this.opts = opts;
    this.engine = engine;
    this.relay = relay;
    this.keys = keys;
  }

  static async create(opts: PeerOptions): Promise<SyncPeer> {
    const keys = deriveKeys(domain, opts.secret);
    const self = await memberFromSeed(opts.seed);
    let peer: SyncPeer | undefined;
    const relay = new RelayClient({
      url: opts.relayUrl || defaultRelay,
      keys,
      self,
      identity: { name: opts.name, deployment: opts.deployment },
      timers: opts.timers,
      serve: (call) => engine.serve({ from: call.from, method: call.method, path: call.path, body: call.body }),
      onChange: () => peer?.siblingsChanged(),
      log: opts.log,
    });
    const engine = new SyncEngine({
      id: self.id,
      name: opts.name,
      store: opts.store,
      history: opts.history,
      state: opts.state,
      maxFileBytes: opts.maxFileBytes,
      skip: opts.skip,
      transport: {
        peers: () => relay.siblings().map((s) => ({ id: s.id, name: s.name ?? s.id.slice(0, 8) })),
        call: (target, method, path, body) => relay.call(target, method, path, body),
      },
      onState: opts.onState,
      onConflict: opts.onConflict,
      onResolved: opts.onResolved,
      onPoke: (from) => peer?.pull(from),
      log: opts.log,
    });
    peer = new SyncPeer(opts, engine, relay, keys);
    return peer;
  }

  get id(): string {
    return this.relay.id;
  }

  async start(): Promise<void> {
    await this.engine.scan();
    void this.engine.pruneHistory().catch((e: unknown) => this.opts.log?.(`history cleanup failed: ${String(e)}`));
    this.relay.start();
    this.sweepTimer = this.opts.timers.setInterval(() => this.sweep(), this.opts.sweepEvery ?? 60_000);
  }

  stop(): void {
    if (this.pokeTimer) this.opts.timers.clearTimeout(this.pokeTimer);
    if (this.sweepTimer) this.opts.timers.clearInterval(this.sweepTimer);
    this.relay.close();
  }

  /** For a phone coming back to the foreground: dial at once and catch up. */
  async wake(): Promise<void> {
    this.relay.wake();
    await this.engine.scan();
    this.sweep();
  }

  async changed(path: string): Promise<void> {
    await this.engine.localChanged(path);
    this.schedulePoke();
  }

  async deleted(path: string): Promise<void> {
    await this.engine.localDeleted(path);
    this.schedulePoke();
  }

  async renamed(from: string, to: string): Promise<void> {
    await this.engine.localRenamed(from, to);
    this.schedulePoke();
  }

  status(): PeerStatus {
    return {
      connected: this.relay.connected,
      peers: this.relay.siblings().map((s) => ({ id: s.id, name: s.name ?? s.id.slice(0, 8), deployment: s.deployment })),
      lastSync: this.lastSync,
      files: Object.values(this.engine.state.entries).filter((e) => e.hash !== null).length,
    };
  }

  /** Pulls everything from every peer now. */
  sweep(): void {
    for (const s of this.relay.siblings()) this.pull(s.id);
  }

  private siblingsChanged(): void {
    const now = new Set(this.relay.siblings().map((s) => s.id));
    for (const id of now) if (!this.seen.has(id)) this.pull(id);
    this.seen = now;
    this.opts.onStatus?.();
  }

  private schedulePoke(): void {
    if (this.pokeTimer) this.opts.timers.clearTimeout(this.pokeTimer);
    this.pokeTimer = this.opts.timers.setTimeout(() => {
      this.pokeTimer = null;
      void this.engine.pokeAll();
    }, this.opts.pokeDelay ?? 500);
  }

  /** Pulls from one peer, once at a time, and once more if asked again meanwhile. */
  pull(peer: string): void {
    if (this.pulling.has(peer)) {
      this.again.add(peer);
      return;
    }
    const before = this.engine.state.seq;
    const run = this.engine
      .pullFrom(peer)
      .then(() => {
        this.lastSync = Date.now();
        // What came in goes on to the others, so a device in between carries it.
        if (this.engine.state.seq !== before) this.schedulePoke();
      })
      .catch((e: Error) => this.opts.log?.(`pull failed: ${e.message}`))
      .finally(() => {
        this.pulling.delete(peer);
        this.opts.onStatus?.();
        if (this.again.delete(peer)) this.pull(peer);
      });
    this.pulling.set(peer, run);
  }
}
