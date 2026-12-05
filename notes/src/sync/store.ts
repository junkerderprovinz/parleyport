/** A folder of files the engine keeps in step: a vault, a directory, a test's memory. */
export interface FileStore {
  /** Every file to sync, with forward slashes and no leading slash. */
  list(): Promise<FileStat[]>;
  read(path: string): Promise<Uint8Array>;
  /** Writes the file, making its folders. */
  write(path: string, data: Uint8Array): Promise<void>;
  remove(path: string): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  exists(path: string): Promise<boolean>;
}

export interface FileStat {
  path: string;
  size: number;
  mtime: number;
}

/** Earlier versions of notes by the hash of their content, the common version a merge starts from. */
export interface History {
  get(hash: string): Promise<Uint8Array | null>;
  put(hash: string, data: Uint8Array): Promise<void>;
}
