import { fromBase64, randomBytes, toBase64, toHex } from './bytes';
import { type GroupKeys, type Member, helloMessage } from './crypto';
import { type Identity, type OpenedCall, groupAge, learnRecipient, openCall, openIdentity, openResult, sealCall, sealIdentity, sealResult, verifyResult } from './protocol';

// A member's connection to a ParleyPort relay, the TypeScript twin of the
// kit's relay.Client: announce, keep the siblings, answer their calls, call
// them. It needs nothing but a WebSocket, so it runs in Obsidian on the
// desktop, in Obsidian's WebView on a phone and in Node.

export const defaultRelay = 'wss://parleyport.halleluja.design/relay/connect';

export interface Sibling extends Identity {
  id: string;
}

export interface Answer {
  status: number;
  body: Uint8Array;
}

export type Serve = (call: OpenedCall) => Promise<Answer>;

/** Handed in because the plugin has to use the window's timers and Node has no window. */
export interface Timers {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
  setInterval(fn: () => void, ms: number): unknown;
  clearInterval(id: unknown): void;
}

export interface RelayOptions {
  url: string;
  keys: GroupKeys;
  self: Member;
  identity: Identity;
  serve: Serve;
  timers: Timers;
  onChange?: () => void;
  log?: (line: string) => void;
}

interface Envelope {
  type: string;
  data?: unknown;
}

interface Pending {
  resolve(a: Answer): void;
  reject(e: Error): void;
  target: string;
  sealed: Uint8Array;
  timer: unknown;
}

const callTimeout = 60_000;
const minBackoff = 1_000;
const maxBackoff = 60_000;
const partBytes = 1 << 20;

export function connectURL(raw: string): string {
  const u = new URL(raw.trim());
  if (u.protocol === 'http:') u.protocol = 'ws:';
  else if (u.protocol === 'https:') u.protocol = 'wss:';
  else if (u.protocol !== 'ws:' && u.protocol !== 'wss:') throw new Error(`${raw} is not a relay address`);
  const path = u.pathname.replace(/\/+$/, '');
  u.pathname = path.endsWith('/connect') ? path : path + '/relay/connect';
  return u.toString();
}

export function relayHost(raw: string): string {
  return new URL(raw).hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
}

export class RelayClient {
  readonly id: string;
  readonly self: Member;
  connected = false;
  private readonly url: string;
  private readonly opts: RelayOptions;
  private socket: WebSocket | null = null;
  private readonly known = new Map<string, Sibling>();
  private readonly recipients = new Map<string, string>();
  private readonly pending = new Map<string, Pending>();
  private backoff = minBackoff;
  private closed = false;
  private retry: unknown = null;

  constructor(opts: RelayOptions) {
    this.opts = opts;
    this.self = opts.self;
    this.id = opts.self.id;
    this.url = connectURL(opts.url);
  }

  start(): void {
    if (!this.socket && !this.closed) this.dial();
  }

  close(): void {
    this.closed = true;
    if (this.retry) this.opts.timers.clearTimeout(this.retry);
    this.socket?.close();
    this.dropped();
  }

  /** Dials again at once, as after a phone comes back to the foreground. */
  wake(): void {
    if (this.closed || this.socket) return;
    if (this.retry) this.opts.timers.clearTimeout(this.retry);
    this.backoff = minBackoff;
    this.dial();
  }

  siblings(): Sibling[] {
    return [...this.known.values()];
  }

  recipientOf(id: string): string | undefined {
    return this.recipients.get(id);
  }

  async call(target: string, method: string, path: string, body?: Uint8Array): Promise<Answer> {
    const socket = this.socket;
    if (!socket || !this.connected) throw new Error('not connected to the relay');
    const requestId = toHex(randomBytes(16));
    const to = this.recipients.get(target) ?? (this.known.get(target)?.age ? (await groupAge(this.opts.keys)).recipient : null);
    const sealed = await sealCall(this.opts.keys, this.self, to, requestId, target, { method, path, body });
    const answer = new Promise<Answer>((resolve, reject) => {
      const timer = this.opts.timers.setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error(`${target} did not answer`));
      }, callTimeout);
      this.pending.set(requestId, { resolve, reject, target, sealed, timer });
    });
    this.send(socket, 'proxy-request', { requestId, target, sealed: toBase64(sealed) });
    return answer;
  }

  private log(line: string): void {
    this.opts.log?.(line);
  }

  private dial(): void {
    let challenged = false;
    const socket = new WebSocket(this.url);
    this.socket = socket;
    socket.onmessage = (event) => {
      if (typeof event.data !== 'string') return;
      let env: Envelope;
      try {
        env = JSON.parse(event.data) as Envelope;
      } catch {
        return;
      }
      if (!challenged) {
        if (env.type !== 'challenge') return;
        challenged = true;
        this.hello(socket, fromBase64((env.data as { nonce: string }).nonce));
        return;
      }
      void this.handle(socket, env);
    };
    socket.onclose = () => {
      if (this.socket !== socket) return;
      this.socket = null;
      this.dropped();
      if (this.closed) return;
      this.retry = this.opts.timers.setTimeout(() => this.dial(), this.backoff);
      this.backoff = Math.min(this.backoff * 2, maxBackoff);
    };
    socket.onerror = () => this.log('relay connection failed');
  }

  private hello(socket: WebSocket, challenge: Uint8Array): void {
    const { keys } = this.opts;
    const host = relayHost(this.url);
    const sealed = sealIdentity(keys.frame, this.id, { ...this.opts.identity, client: false, age: true });
    this.send(socket, 'hello', {
      key: keys.group,
      announce: { instanceId: this.id, sealed: toBase64(sealed) },
      proof: { kind: 'instance', relay: host, key: toBase64(this.self.publicKey), sig: toBase64(this.self.sign(helloMessage(keys.group, host, this.id, 'instance', challenge))) },
    });
    this.connected = true;
    this.backoff = minBackoff;
    this.log('connected to the relay');
    this.opts.onChange?.();
  }

  private dropped(): void {
    const was = this.connected || this.known.size > 0;
    this.connected = false;
    this.known.clear();
    for (const [id, p] of this.pending) {
      this.opts.timers.clearTimeout(p.timer);
      p.reject(new Error('the relay connection dropped before the answer came'));
      this.pending.delete(id);
    }
    if (was) this.opts.onChange?.();
  }

  private send(socket: WebSocket, type: string, data: unknown): void {
    socket.send(JSON.stringify({ type, data }));
  }

  private async handle(socket: WebSocket, env: Envelope): Promise<void> {
    switch (env.type) {
      case 'announce': {
        const a = env.data as { instanceId?: string; sealed?: string };
        if (!a.instanceId || a.instanceId === this.id || !a.sealed) return;
        let id: Identity;
        try {
          id = openIdentity(this.opts.keys.frame, a.instanceId, fromBase64(a.sealed));
        } catch {
          return;
        }
        if (id.client || !/^[0-9a-f]{40}$/.test(a.instanceId)) return;
        this.known.set(a.instanceId, { ...id, id: a.instanceId });
        this.opts.onChange?.();
        return;
      }
      case 'presence': {
        const p = env.data as { instanceId?: string; online?: boolean };
        if (p.instanceId && !p.online && this.known.delete(p.instanceId)) this.opts.onChange?.();
        return;
      }
      case 'proxy-response': {
        const r = env.data as { requestId?: string; sealed?: string; error?: string };
        const p = r.requestId ? this.pending.get(r.requestId) : undefined;
        if (!p || !r.requestId) return;
        this.pending.delete(r.requestId);
        this.opts.timers.clearTimeout(p.timer);
        try {
          p.resolve(await this.opened(r.requestId, p, r));
        } catch (e) {
          p.reject(e as Error);
        }
        return;
      }
      case 'proxy-request':
        await this.answer(socket, env.data as { requestId?: string; target?: string; sealed?: string; framing?: number });
    }
  }

  private async opened(requestId: string, p: Pending, r: { sealed?: string; error?: string }): Promise<Answer> {
    // Error is the one field a hostile relay can write, so it never stands for an answer.
    if (r.error || !r.sealed) throw new Error(r.error || 'empty answer');
    const res = await openResult(this.opts.keys, this.self, requestId, fromBase64(r.sealed));
    if (!verifyResult(this.opts.keys, requestId, p.target, p.sealed, res)) throw new Error(`${p.target}'s answer is not signed by its key`);
    const recipient = learnRecipient(this.opts.keys, p.target, res);
    if (recipient) this.recipients.set(p.target, recipient);
    return { status: res.status, body: res.body };
  }

  private async answer(socket: WebSocket, req: { requestId?: string; target?: string; sealed?: string; framing?: number }): Promise<void> {
    if (!req.requestId || !req.sealed) return;
    const sealedCall = fromBase64(req.sealed);
    let call: OpenedCall;
    try {
      call = await openCall(this.opts.keys, this.self, req.requestId, this.id, sealedCall);
    } catch {
      // Whoever sealed it holds the group key but not the phrase; an answer would only confirm the key.
      return;
    }
    let result: Answer;
    try {
      result = call.signatureValid ? await this.opts.serve(call) : { status: 403, body: new TextEncoder().encode('{"code":"memberSignature"}') };
    } catch (e) {
      this.log(`serving ${call.path} failed: ${(e as Error).message}`);
      result = { status: 500, body: new Uint8Array() };
    }
    const sealed = await sealResult(this.opts.keys, this.self, call.replyTo, req.requestId, sealedCall, result);
    if (this.socket !== socket) return;
    if (req.framing !== 1 || sealed.length <= partBytes) {
      this.send(socket, 'proxy-response', { requestId: req.requestId, sealed: toBase64(sealed) });
      return;
    }
    const parts = Math.ceil(sealed.length / partBytes);
    for (let i = 0; i < parts; i++) {
      this.send(socket, 'proxy-response', { requestId: req.requestId, sealed: toBase64(sealed.subarray(i * partBytes, (i + 1) * partBytes)), part: i, parts });
    }
  }
}

