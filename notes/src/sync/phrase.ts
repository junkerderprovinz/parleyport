import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { randomBytes } from './bytes';

// The kit's phrase is BIP39 over a 16-byte secret, so the same twelve words
// join a group from either side.

export const secretToPhrase = (secret: Uint8Array): string => entropyToMnemonic(secret, wordlist);

export function phraseToSecret(words: string): Uint8Array {
  const normal = words.trim().toLowerCase().split(/\s+/).join(' ');
  return mnemonicToEntropy(normal, wordlist);
}

export function newSecret(): { secret: Uint8Array; words: string } {
  const secret = randomBytes(16);
  return { secret, words: secretToPhrase(secret) };
}
