import { gcm } from '@noble/ciphers/aes.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bech32 } from '@scure/base';
import { identityToRecipient } from 'age-encryption';
import { concat, randomBytes, toHex, utf8 } from './bytes';

// Everything here mirrors the ParleyPort kit byte for byte, so this side can
// join a group with Go members on the same relay. test/vectors.json is made by
// the kit itself (see interop/).

export interface GroupKeys {
  domain: string;
  /** Presented to the relay in the hello, hex. */
  group: string;
  /** AES-256 key every frame is sealed under. It never leaves a member. */
  frame: Uint8Array;
  callLabel: string;
  resultLabel: string;
}

export function deriveKeys(domain: string, secret: Uint8Array): GroupKeys {
  const derive = (label: string) => sha256(concat(utf8(domain + label), secret));
  return {
    domain,
    group: toHex(derive('/relay/group-key/v1')),
    frame: derive('/relay/frame-key/v1'),
    callLabel: domain + '/relay/member-call/v1',
    resultLabel: domain + '/relay/member-result/v1',
  };
}

export interface AgeKey {
  identity: string;
  recipient: string;
}

async function ageFromSeed(seed: Uint8Array): Promise<AgeKey> {
  const secret = hkdf(sha256, seed, undefined, utf8('parleyport member age key v1'), 32);
  const identity = bech32.encode('AGE-SECRET-KEY-PQ-', bech32.toWords(secret), false).toUpperCase();
  return { identity, recipient: await identityToRecipient(identity) };
}

/** The age key every member of the group holds, drawn from the frame key. */
export function groupAgeIdentity(frame: Uint8Array): Promise<AgeKey> {
  return ageFromSeed(hkdf(sha256, frame, undefined, utf8('parleyport group age key v1'), 32));
}

export interface Member extends AgeKey {
  seed: Uint8Array;
  publicKey: Uint8Array;
  id: string;
  sign(message: Uint8Array): Uint8Array;
}

export function instanceId(publicKey: Uint8Array): string {
  return publicKey.length === 32 ? toHex(sha256(publicKey).slice(0, 20)) : '';
}

export async function memberFromSeed(seed: Uint8Array): Promise<Member> {
  const publicKey = ed25519.getPublicKey(seed);
  return {
    seed,
    publicKey,
    id: instanceId(publicKey),
    ...(await ageFromSeed(seed)),
    sign: (message) => ed25519.sign(message, seed),
  };
}

export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

function u64(n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt.asUintN(64, BigInt(n)));
  return out;
}

/** The kit's signed layout: label, a zero byte, each field after its length, then n. */
export function message(label: string, n: number | bigint, ...fields: Uint8Array[]): Uint8Array {
  return concat(utf8(label + '\0'), ...fields.flatMap((f) => [u64(f.length), f]), u64(n));
}

export function helloMessage(groupKey: string, relayHost: string, id: string, kind: string, challenge: Uint8Array): Uint8Array {
  return message('knightloader/relay/member-hello/v3', 0, utf8(groupKey), utf8(relayHost), utf8(id), utf8(kind), challenge);
}

const nonceLength = 12;

export function seal(key: Uint8Array, aad: string, plain: Uint8Array): Uint8Array {
  const nonce = randomBytes(nonceLength);
  return concat(nonce, gcm(key, nonce, utf8(aad)).encrypt(plain));
}

export function open(key: Uint8Array, aad: string, sealed: Uint8Array): Uint8Array {
  if (sealed.length < nonceLength) throw new Error('frame could not be opened');
  try {
    return gcm(key, sealed.subarray(0, nonceLength), utf8(aad)).decrypt(sealed.subarray(nonceLength));
  } catch {
    throw new Error('frame could not be opened');
  }
}

export { sha256 };
