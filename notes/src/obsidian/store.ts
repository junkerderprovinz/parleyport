import { type DataAdapter, TFile, type Vault, normalizePath } from 'obsidian';
import { utf8 } from '../sync/bytes';
import { hashOf } from '../sync/engine';
import type { FileStat, FileStore, History, Version } from '../sync/store';

// The vault as the engine sees it. Hidden folders such as .obsidian and .trash
// stay out, because Vault lists neither. A file deleted by a peer goes to the
// vault's own .trash, so nothing a sync removes is gone for good.

export class VaultStore implements FileStore {
  constructor(private readonly vault: Vault) {}

  async list(): Promise<FileStat[]> {
    return this.vault.getFiles().map((f) => ({ path: f.path, size: f.stat.size, mtime: f.stat.mtime }));
  }

  async read(path: string): Promise<Uint8Array> {
    return new Uint8Array(await this.vault.readBinary(this.file(path)));
  }

  async write(path: string, data: Uint8Array): Promise<void> {
    const buffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
    const existing = this.vault.getAbstractFileByPath(normalizePath(path));
    if (existing instanceof TFile) {
      await this.vault.modifyBinary(existing, buffer);
      return;
    }
    await this.folders(path);
    await this.vault.createBinary(normalizePath(path), buffer);
  }

  async remove(path: string): Promise<void> {
    await this.vault.trash(this.file(path), false);
  }

  async rename(from: string, to: string): Promise<void> {
    await this.folders(to);
    await this.vault.rename(this.file(from), normalizePath(to));
  }

  async exists(path: string): Promise<boolean> {
    return this.vault.getAbstractFileByPath(normalizePath(path)) instanceof TFile;
  }

  private file(path: string): TFile {
    const f = this.vault.getAbstractFileByPath(normalizePath(path));
    if (!(f instanceof TFile)) throw new Error(`${path} is not in the vault`);
    return f;
  }

  private async folders(path: string): Promise<void> {
    const parts = normalizePath(path).split('/').slice(0, -1);
    for (let i = 1; i <= parts.length; i++) {
      const folder = parts.slice(0, i).join('/');
      if (!this.vault.getAbstractFileByPath(folder)) await this.vault.createFolder(folder);
    }
  }
}

/** Earlier versions of notes in the plugin's folder, outside the vault's files. */
export class AdapterHistory implements History {
  constructor(
    private readonly adapter: DataAdapter,
    private readonly dir: string,
  ) {}

  async get(hash: string): Promise<Uint8Array | null> {
    const path = `${this.dir}/${hash}`;
    return (await this.adapter.exists(path)) ? new Uint8Array(await this.adapter.readBinary(path)) : null;
  }

  async put(hash: string, data: Uint8Array): Promise<void> {
    if (!(await this.adapter.exists(this.dir))) await this.adapter.mkdir(this.dir);
    await this.adapter.writeBinary(`${this.dir}/${hash}`, data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer);
  }

  // A path can hold characters no file name may, so its list is filed under the path's hash.
  private log(path: string): string {
    return `${this.dir}/versions/${hashOf(utf8(path))}.json`;
  }

  async versions(path: string): Promise<Version[]> {
    const log = this.log(path);
    return (await this.adapter.exists(log)) ? (JSON.parse(await this.adapter.read(log)) as Version[]) : [];
  }

  async setVersions(path: string, versions: Version[]): Promise<void> {
    const log = this.log(path);
    if (versions.length === 0) {
      if (await this.adapter.exists(log)) await this.adapter.remove(log);
      return;
    }
    if (!(await this.adapter.exists(`${this.dir}/versions`))) await this.adapter.mkdir(`${this.dir}/versions`);
    await this.adapter.write(log, JSON.stringify(versions));
  }

  async prune(keep: Set<string>): Promise<void> {
    if (!(await this.adapter.exists(this.dir))) return;
    for (const file of (await this.adapter.list(this.dir)).files) {
      const name = file.slice(file.lastIndexOf('/') + 1);
      if (/^[0-9a-f]{64}$/.test(name) && !keep.has(name)) await this.adapter.remove(file);
    }
  }
}
