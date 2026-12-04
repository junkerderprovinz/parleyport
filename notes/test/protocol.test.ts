import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { fromBase64, toBase64, utf8 } from '../src/sync/bytes';
import { deriveKeys, groupAgeIdentity, helloMessage, memberFromSeed, open, seal } from '../src/sync/crypto';
import { phraseToSecret, secretToPhrase } from '../src/sync/phrase';
import { openCall, openIdentity, openResult, sealCall, sealIdentity, sealResult, verifyResult } from '../src/sync/protocol';

const v = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8')) as Record<string, string>;
const secret = fromBase64(v.secret!);
const seed = fromBase64(v.seed!);
const keys = deriveKeys(v.domain!, secret);

describe('keys made like the ParleyPort kit', () => {
  it('derives the group key and the frame key from the secret', () => {
    expect(keys.group).toBe(v.groupKey);
    expect(toBase64(keys.frame)).toBe(v.frameKey);
  });

  it('turns a secret into the same twelve words and back', () => {
    expect(secretToPhrase(secret)).toBe(v.words);
    expect(toBase64(phraseToSecret(v.words!))).toBe(v.secret);
  });

  it('refuses a phrase with a swapped word', () => {
    const words = v.words!.split(' ');
    [words[0], words[1]] = [words[1]!, words[0]!];
    expect(() => phraseToSecret(words.join(' '))).toThrow();
  });

  it('makes the instance id, the public key and the age recipient from the seed', async () => {
    const m = await memberFromSeed(seed);
    expect(m.id).toBe(v.id);
    expect(toBase64(m.publicKey)).toBe(v.public);
    expect(m.recipient).toBe(v.recipient);
  });

  it('draws the group age key from the frame key', async () => {
    const { recipient } = await groupAgeIdentity(keys.frame);
    expect(recipient).toBe(v.groupRecipient);
  });

  it('lays out the hello proof message', () => {
    const msg = helloMessage(keys.group, 'relay.example.org', v.id!, 'instance', utf8('challenge'));
    expect(toBase64(msg)).toBe(v.helloMessage);
  });
});

describe('frames sealed by the kit', () => {
  it('opens a sealed identity', () => {
    const id = openIdentity(keys.frame, v.id!, fromBase64(v.sealedIdentity!));
    expect(id).toMatchObject({ name: 'Gerät A', deployment: 'desktop', age: true });
  });

  it('opens a call sealed under the frame key and checks its signature', async () => {
    const call = await openCall(keys, null, 'req-frame', v.target!, fromBase64(v.frameCall!));
    expect(call.method).toBe('GET');
    expect(call.path).toBe('/sync/changes?since=3');
    expect(new TextDecoder().decode(call.body)).toBe('körper');
    expect(call.from).toBe(v.id);
    expect(call.signatureValid).toBe(true);
  });

  it('opens a call sealed to the member alone', async () => {
    const m = await memberFromSeed(seed);
    const call = await openCall(keys, m, 'req-age', m.id, fromBase64(v.ageCall!));
    expect(call.signatureValid).toBe(true);
    expect(call.replyTo).toBe(v.recipient);
  });

  it('opens a call sealed to the group age key', async () => {
    const m = await memberFromSeed(new Uint8Array(32).fill(1));
    const call = await openCall(keys, m, 'req-group', v.id!, fromBase64(v.groupCall!));
    expect(call.id).toBe('req-group');
  });

  it('opens an answer under the frame key and to the member, and trusts only the target', async () => {
    const m = await memberFromSeed(seed);
    for (const sealed of [v.frameResult!, v.ageResult!]) {
      const res = await openResult(keys, m, 'req-frame', fromBase64(sealed));
      expect(res.status).toBe(200);
      expect(verifyResult(keys, 'req-frame', v.id!, fromBase64(v.frameCall!), res)).toBe(true);
      expect(verifyResult(keys, 'req-frame', v.target!, fromBase64(v.frameCall!), res)).toBe(false);
    }
  });

  it('refuses a frame opened with the wrong additional data', () => {
    const sealed = seal(keys.frame, 'a', utf8('x'));
    expect(open(keys.frame, 'a', sealed)).toEqual(utf8('x'));
    expect(() => open(keys.frame, 'b', sealed)).toThrow();
  });
});

describe('frames sealed here, opened here', () => {
  it('round-trips a signed call and its signed answer through age', async () => {
    const caller = await memberFromSeed(new Uint8Array(32).fill(2));
    const target = await memberFromSeed(new Uint8Array(32).fill(3));
    const body = utf8('{"since":0}');
    const sealedCall = await sealCall(keys, caller, target.recipient, 'r1', target.id, { method: 'POST', path: '/x', body });
    const call = await openCall(keys, target, 'r1', target.id, sealedCall);
    expect(call.signatureValid).toBe(true);
    expect(call.from).toBe(caller.id);
    const sealedResult = await sealResult(keys, target, call.replyTo, 'r1', sealedCall, { status: 201, body: utf8('ok') });
    const res = await openResult(keys, caller, 'r1', sealedResult);
    expect(res.status).toBe(201);
    expect(verifyResult(keys, 'r1', target.id, sealedCall, res)).toBe(true);
    expect(res.age).toBe(target.recipient);
  });

  it('seals an identity a member can open', () => {
    const sealed = sealIdentity(keys.frame, 'abc', { name: 'Telefon', age: true });
    expect(openIdentity(keys.frame, 'abc', sealed).name).toBe('Telefon');
    expect(() => openIdentity(keys.frame, 'abd', sealed)).toThrow();
  });
});
