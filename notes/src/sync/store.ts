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
/** One version of a note: its content's hash, when this device met it and who wrote it. */
export interface Version {
  hash: string;
  at: number;
  by: string;
}

export interface History {
  get(hash: string): Promise<Uint8Array | null>;
  put(hash: string, data: Uint8Array): Promise<void>;
  /** The versions of path, newest first. */
  versions(path: string): Promise<Version[]>;
  /** Replaces the versions of path. An empty list forgets them. */
  setVersions(path: string, versions: Version[]): Promise<void>;
  /** Removes every stored content whose hash is not in keep. */
  prune(keep: Set<string>): Promise<void>;
}
