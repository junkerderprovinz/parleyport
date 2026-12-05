import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromUtf8, utf8 } from '../src/sync/bytes';
import { FsHistory, FsStore } from '../src/headless/fsStore';

const fresh = () => mkdtempSync(join(tmpdir(), 'fsstore-'));

describe('folder store', () => {
  it('lists files with forward slashes and leaves hidden folders out', async () => {
    const root = fresh();
    mkdirSync(join(root, 'Ordner', 'Unter'), { recursive: true });
    mkdirSync(join(root, '.obsidian'));
    writeFileSync(join(root, 'Ordner', 'Unter', 'a.md'), 'a');
    writeFileSync(join(root, '.obsidian', 'app.json'), '{}');
    writeFileSync(join(root, 'b.md'), 'bb');
    const files = await new FsStore(root).list();
    expect(files.map((f) => f.path).sort()).toEqual(['Ordner/Unter/a.md', 'b.md']);
    expect(files.find((f) => f.path === 'b.md')?.size).toBe(2);
  });

  it('writes into folders it makes and reads back', async () => {
    const s = new FsStore(fresh());
    await s.write('Neu/Tief/n.md', utf8('Inhalt'));
    expect(fromUtf8(await s.read('Neu/Tief/n.md'))).toBe('Inhalt');
    expect(await s.exists('Neu/Tief/n.md')).toBe(true);
    expect(await s.exists('Neu/Tief')).toBe(false);
  });

  it('moves a removed file into the trash folder instead of deleting it', async () => {
    const root = fresh();
    const s = new FsStore(root);
    await s.write('weg.md', utf8('noch da'));
    await s.remove('weg.md');
    expect(await s.exists('weg.md')).toBe(false);
    expect(readFileSync(join(root, '.trash', 'weg.md'), 'utf8')).toBe('noch da');
  });

  it('renames into a folder that does not exist yet', async () => {
    const root = fresh();
    const s = new FsStore(root);
    await s.write('alt.md', utf8('x'));
    await s.rename('alt.md', 'Archiv/neu.md');
    expect(existsSync(join(root, 'alt.md'))).toBe(false);
    expect(fromUtf8(await s.read('Archiv/neu.md'))).toBe('x');
  });

  it('refuses a path that leaves the folder', async () => {
    const s = new FsStore(fresh());
    await expect(s.write('../draußen.md', utf8('x'))).rejects.toThrow();
    await expect(s.read('/etc/passwd')).rejects.toThrow();
  });
});

describe('folder history', () => {
  it('gives back a version by its hash', async () => {
    const h = new FsHistory(join(fresh(), 'history'));
    await h.put('ab12', utf8('# Alt'));
    expect(fromUtf8((await h.get('ab12'))!)).toBe('# Alt');
  });

  it('has nothing for a hash it never kept', async () => {
    expect(await new FsHistory(fresh()).get('ab12')).toBeNull();
  });

  it('keeps the versions of a path whose name no file could carry', async () => {
    const h = new FsHistory(join(fresh(), 'history'));
    const versions = [{ hash: 'a'.repeat(64), at: 2, by: 'Handy' }];
    await h.setVersions('Fragen: was? wie*.md', versions);
    expect(await h.versions('Fragen: was? wie*.md')).toEqual(versions);
    await h.setVersions('Fragen: was? wie*.md', []);
    expect(await h.versions('Fragen: was? wie*.md')).toEqual([]);
  });

  it('prunes the content it is not told to keep and leaves the version lists alone', async () => {
    const dir = join(fresh(), 'history');
    const h = new FsHistory(dir);
    const [keep, drop] = ['a'.repeat(64), 'b'.repeat(64)];
    await h.put(keep, utf8('bleibt'));
    await h.put(drop, utf8('geht'));
    await h.setVersions('Plan.md', [{ hash: keep, at: 1, by: 'A' }]);
    await h.prune(new Set([keep]));
    expect(await h.get(drop)).toBeNull();
    expect(fromUtf8((await h.get(keep))!)).toBe('bleibt');
    expect(await h.versions('Plan.md')).toHaveLength(1);
  });
});
