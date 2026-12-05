import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

vi.mock('obsidian', () => ({ getLanguage: () => 'en' }));

const bundled = ['src/sync', 'src/obsidian'].flatMap((dir) =>
  readdirSync(dir).filter((f) => f.endsWith('.ts')).map((f) => join(dir, f)),
);

describe('the plugin on older phones', () => {
  // Safari before iOS 16.4 rejects the whole bundle on a lookbehind.
  it('uses no regex lookbehind', () => {
    for (const file of bundled) expect(readFileSync(file, 'utf8'), file).not.toMatch(/\(\?<[=!]/);
  });
});

describe('the leave-out hint', () => {
  it('names the config folder the vault really uses', async () => {
    const { t } = await import('../src/obsidian/i18n');
    expect(t.skipHint('.config')).toContain('.config');
    expect(t.skipHint('.config')).not.toContain('.obsidian');
  });
});
