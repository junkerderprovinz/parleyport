import type { FileStat, FileStore } from './store';

export class MemoryStore implements FileStore {
  private readonly files = new Map<string, { data: Uint8Array; mtime: number }>();
  private clock = 0;

  async list(): Promise<FileStat[]> {
    return [...this.files].map(([path, f]) => ({ path, size: f.data.length, mtime: f.mtime }));
  }

  async read(path: string): Promise<Uint8Array> {
    const f = this.files.get(path);
    if (!f) throw new Error(`${path} does not exist`);
    return f.data.slice();
  }

  async write(path: string, data: Uint8Array): Promise<void> {
    this.files.set(path, { data: data.slice(), mtime: ++this.clock });
  }

  async remove(path: string): Promise<void> {
    this.files.delete(path);
  }

  async rename(from: string, to: string): Promise<void> {
    const f = this.files.get(from);
    if (!f) throw new Error(`${from} does not exist`);
    this.files.delete(from);
    this.files.set(to, f);
  }

  async exists(path: string): Promise<boolean> {
    return this.files.has(path);
  }

  paths(): string[] {
    return [...this.files.keys()].sort();
  }
}
