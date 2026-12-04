import { Decrypter, Encrypter } from 'age-encryption';
import { equal, fromBase64, fromUtf8, toBase64, toHex, utf8 } from './bytes';
import { type AgeKey, type GroupKeys, type Member, groupAgeIdentity, message, open, seal, sha256, verify } from './crypto';

// The frames of the ParleyPort relay protocol (kit/relay/protocol.go): one
// JSON text message {type, data} per frame, bytes as base64.

export interface Identity {
  name?: string;
  deployment?: string;
  client?: boolean;
  address?: string;
  member?: string;
  age?: boolean;
}

export interface CallInput {
  method: string;
  path: string;
  body?: Uint8Array;
}

export interface OpenedCall {
  method: string;
  path: string;
  body: Uint8Array;
  id: string;
  sent: number;
  from: string;
  kind: string;
  signatureValid: boolean;
  /** The caller's own age recipient, when it signed one, which the answer is sealed to. */
  replyTo: string | null;
}

export interface ResultInput {
  status: number;
  body?: Uint8Array;
}

export interface OpenedResult {
  status: number;
  body: Uint8Array;
  key: Uint8Array;
  sig: Uint8Array;
  age: string;
  ageSig: Uint8Array;
}

interface WireCall {
  method: string;
  path: string;
  body?: string;
  id: string;
  sent: number;
  from?: string;
  kind?: string;
  key?: string;
  sig?: string;
  age?: string;
  ageSig?: string;
}

interface WireResult {
  id?: string;
  status: number;
  body?: string;
  key?: string;
  sig?: string;
  age?: string;
  ageSig?: string;
}

const announceAAD = (id: string) => 'announce\0' + id;
const requestAAD = (requestId: string, target: string) => 'proxy-request\0' + requestId + '\0' + target;
const responseAAD = (requestId: string) => 'proxy-response\0' + requestId;

const ageHeader = utf8('age-encryption.org/v1\n');
const sealedWithAge = (sealed: Uint8Array) => sealed.length >= ageHeader.length && equal(sealed.subarray(0, ageHeader.length), ageHeader);

const b64 = (b?: Uint8Array) => (b && b.length ? toBase64(b) : undefined);
const unb64 = (s?: string | null) => (s ? fromBase64(s) : new Uint8Array());

export function sealIdentity(frame: Uint8Array, instanceId: string, id: Identity): Uint8Array {
  return seal(frame, announceAAD(instanceId), utf8(JSON.stringify(id)));
}

export function openIdentity(frame: Uint8Array, instanceId: string, sealed: Uint8Array): Identity {
  return JSON.parse(fromUtf8(open(frame, announceAAD(instanceId), sealed))) as Identity;
}

const groupAges = new WeakMap<Uint8Array, Promise<AgeKey>>();

export function groupAge(keys: GroupKeys): Promise<AgeKey> {
  let age = groupAges.get(keys.frame);
  if (!age) {
    age = groupAgeIdentity(keys.frame);
    groupAges.set(keys.frame, age);
  }
  return age;
}

async function ageSeal(recipient: string, plain: Uint8Array): Promise<Uint8Array> {
  const e = new Encrypter();
  e.addRecipient(recipient);
  return e.encrypt(plain);
}

/** Opens an age file with the member's own key or else the group's, and reports which. */
async function ageOpen(keys: GroupKeys, own: Member | null, sealed: Uint8Array): Promise<{ plain: Uint8Array; toGroup: boolean }> {
  const group = await groupAge(keys);
  for (const [identity, toGroup] of [[own?.identity, false], [group.identity, true]] as const) {
    if (!identity) continue;
    const d = new Decrypter();
    d.addIdentity(identity);
    try {
      return { plain: await d.decrypt(sealed), toGroup };
    } catch {
      // try the next key
    }
  }
  throw new Error('frame could not be opened');
}

export function memberId(kind: string, key: Uint8Array): string {
  if (key.length !== 32) return '';
  const sum = sha256(key);
  switch (kind) {
    case 'instance':
      return toHex(sum.subarray(0, 20));
    case 'mobile':
      return 'phone-' + toHex(sum);
    case 'extension':
      return 'browser-' + toHex(sum);
    case 'viewer':
      return 'viewer-' + toHex(sum);
  }
  return '';
}

function callMessage(keys: GroupKeys, target: string, c: WireCall): Uint8Array {
  return message(keys.callLabel, c.sent, utf8(c.id), utf8(target), utf8(c.method), utf8(c.path), unb64(c.body), utf8(c.from ?? ''), utf8(c.kind ?? ''));
}

const ageMessage = (keys: GroupKeys, id: string, recipient: string) => message(keys.callLabel + '/age-recipient', 0, utf8(id), utf8(recipient));

function signedRecipient(keys: GroupKeys, id: string, key: Uint8Array, recipient: string | undefined, sig: Uint8Array): string | null {
  if (!recipient || !recipient.startsWith('age1pq1')) return null;
  return verify(key, ageMessage(keys, id, recipient), sig) ? recipient : null;
}

/** Seals a signed call for target, to its age recipient when one is given. */
export async function sealCall(keys: GroupKeys, from: Member, to: string | null, requestId: string, target: string, input: CallInput): Promise<Uint8Array> {
  const c: WireCall = {
    method: input.method,
    path: input.path,
    body: b64(input.body),
    id: requestId,
    sent: Math.floor(Date.now() / 1000),
    from: from.id,
    kind: 'instance',
  };
  c.key = toBase64(from.publicKey);
  c.sig = toBase64(from.sign(callMessage(keys, target, c)));
  c.age = from.recipient;
  c.ageSig = toBase64(from.sign(ageMessage(keys, from.id, from.recipient)));
  const plain = utf8(JSON.stringify(c));
  return to ? ageSeal(to, plain) : seal(keys.frame, requestAAD(requestId, target), plain);
}

export async function openCall(keys: GroupKeys, own: Member | null, requestId: string, target: string, sealed: Uint8Array): Promise<OpenedCall> {
  let plain: Uint8Array;
  let toGroup = false;
  if (sealedWithAge(sealed)) ({ plain, toGroup } = await ageOpen(keys, own, sealed));
  else plain = open(keys.frame, requestAAD(requestId, target), sealed);
  const c = JSON.parse(fromUtf8(plain)) as WireCall;
  const key = unb64(c.key);
  const sig = unb64(c.sig);
  const signed = key.length > 0 || sig.length > 0;
  // Only its signature ties a call sealed to the group to its target.
  if (c.id !== requestId || (toGroup && !signed)) throw new Error('frame could not be opened');
  const from = c.from ?? '';
  const kind = c.kind ?? '';
  return {
    method: c.method,
    path: c.path,
    body: unb64(c.body),
    id: c.id,
    sent: c.sent,
    from,
    kind,
    signatureValid: signed && verify(key, callMessage(keys, target, c), sig),
    replyTo: memberId(kind, key) === from ? signedRecipient(keys, from, key, c.age, unb64(c.ageSig)) : null,
  };
}

function resultMessage(keys: GroupKeys, requestId: string, from: string, sealedCall: Uint8Array, status: number, body: Uint8Array): Uint8Array {
  return message(keys.resultLabel, BigInt(status), utf8(requestId), utf8(from), sha256(sealedCall), body);
}

/** Seals the signed answer to a call that arrived sealed as sealedCall. */
export async function sealResult(keys: GroupKeys, self: Member, replyTo: string | null, requestId: string, sealedCall: Uint8Array, input: ResultInput): Promise<Uint8Array> {
  const body = input.body ?? new Uint8Array();
  const r: WireResult = {
    status: input.status,
    body: b64(body),
    key: toBase64(self.publicKey),
    sig: toBase64(self.sign(resultMessage(keys, requestId, self.id, sealedCall, input.status, body))),
    age: self.recipient,
    ageSig: toBase64(self.sign(ageMessage(keys, self.id, self.recipient))),
  };
  if (replyTo) r.id = requestId;
  const plain = utf8(JSON.stringify(r));
  return replyTo ? ageSeal(replyTo, plain) : seal(keys.frame, responseAAD(requestId), plain);
}

export async function openResult(keys: GroupKeys, own: Member | null, requestId: string, sealed: Uint8Array): Promise<OpenedResult> {
  const withAge = sealedWithAge(sealed);
  const plain = withAge ? (await ageOpen(keys, own, sealed)).plain : open(keys.frame, responseAAD(requestId), sealed);
  const r = JSON.parse(fromUtf8(plain)) as WireResult;
  if (withAge && r.id !== requestId) throw new Error('frame could not be opened');
  return { status: r.status, body: unb64(r.body), key: unb64(r.key), sig: unb64(r.sig), age: r.age ?? '', ageSig: unb64(r.ageSig) };
}

/** Reports whether res is target's own answer to the call sent as sealedCall. */
export function verifyResult(keys: GroupKeys, requestId: string, target: string, sealedCall: Uint8Array, res: OpenedResult): boolean {
  return memberId('instance', res.key) === target && verify(res.key, resultMessage(keys, requestId, target, sealedCall, res.status, res.body), res.sig);
}

/** The age recipient target signed in its answer, null when it signed none. */
export function learnRecipient(keys: GroupKeys, target: string, res: OpenedResult): string | null {
  if (memberId('instance', res.key) !== target) return null;
  return signedRecipient(keys, target, res.key, res.age, res.ageSig);
}
