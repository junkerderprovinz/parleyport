import { mkdir, readFile, readdir, rename, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { utf8 } from '../src/sync/bytes';
import { hashOf } from '../src/sync/engine';
import type { FileStat, FileStore, History, Version } from '../src/sync/store';

// A plain folder as a vault. Hidden entries stay out, as they do in Obsidian,
// and a removed file goes to .trash like Obsidian's local trash.

export class FsStore implements FileStore {
  private readonly root: string;

  constructor(root: string) {
    this.root = resolve(root);
  }

  private full(path: string): string {
    const full = resolve(this.root, path);
    if (!full.startsWith(this.root + sep)) throw new Error(`${path} is outside the folder`);
    return full;
  }

  async list(): Promise<FileStat[]> {
    const out: FileStat[] = [];
    const walk = async (dir: string) => {
      for (const d of await readdir(dir, { withFileTypes: true })) {
        if (d.name.startsWith('.')) continue;
        const full = join(dir, d.name);
        if (d.isDirectory()) await walk(full);
        else if (d.isFile()) {
          const s = await stat(full);
          out.push({ path: relative(this.root, full).split(sep).join('/'), size: s.size, mtime: Math.floor(s.mtimeMs) });
        }
      }
    };
    await walk(this.root);
    return out;
  }

  async read(path: string): Promise<Uint8Array> {
    return new Uint8Array(await readFile(this.full(path)));
  }

  async write(path: string, data: Uint8Array): Promise<void> {
    const full = this.full(path);
    await mkdir(dirname(full), { recursive: true });
    const temp = join(dirname(full), `.${Date.now()}.part`);
    await writeFile(temp, data);
    await rename(temp, full);
  }

  async remove(path: string): Promise<void> {
    const to = join(this.root, '.trash', path);
    await mkdir(dirname(to), { recursive: true });
    await rename(this.full(path), to);
  }

  async rename(from: string, to: string): Promise<void> {
    const target = this.full(to);
    await mkdir(dirname(target), { recursive: true });
    await rename(this.full(from), target);
  }

  async exists(path: string): Promise<boolean> {
    try {
      return (await stat(this.full(path))).isFile();
    } catch {
      return false;
    }
  }
}

/** Earlier versions of notes as files named by their hash. */
export class FsHistory implements History {
  constructor(private readonly dir: string) {}

  async get(hash: string): Promise<Uint8Array | null> {
    try {
      return new Uint8Array(await readFile(join(this.dir, hash)));
    } catch {
      return null;
    }
  }

  async put(hash: string, data: Uint8Array): Promise<void> {
    await mkdir(this.dir, { recursive: true });
    await writeFile(join(this.dir, hash), data);
  }

  // A path can hold characters no file name may, so its list is filed under the path's hash.
  private log(path: string): string {
    return join(this.dir, 'versions', `${hashOf(utf8(path))}.json`);
  }

  async versions(path: string): Promise<Version[]> {
    try {
      return JSON.parse(await readFile(this.log(path), 'utf8')) as Version[];
    } catch {
      return [];
    }
  }

  async setVersions(path: string, versions: Version[]): Promise<void> {
    if (versions.length === 0) return rm(this.log(path), { force: true });
    await mkdir(join(this.dir, 'versions'), { recursive: true });
    await writeFile(this.log(path), JSON.stringify(versions));
  }

  async prune(keep: Set<string>): Promise<void> {
    for (const name of await readdir(this.dir).catch(() => [])) {
      if (/^[0-9a-f]{64}$/.test(name) && !keep.has(name)) await rm(join(this.dir, name), { force: true });
    }
  }
}
