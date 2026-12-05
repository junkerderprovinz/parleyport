import { Modal, Notice, Platform, Plugin, TFile, debounce } from 'obsidian';
import { fromBase64, randomBytes, toBase64 } from '../sync/bytes';
import { mergeable } from '../sync/engine';
import { SyncPeer } from '../sync/peer';
import type { Timers } from '../sync/relay';
import type { Conflict, SyncState } from '../sync/engine';
import { ConflictModal } from './conflicts';
import { t } from './i18n';
import { SettingsTab } from './settings';
import { AdapterHistory, VaultStore } from './store';
import { VersionsModal } from './versions';

export interface Settings {
  name: string;
  ownRelay: boolean;
  relayUrl: string;
  maxMB: number;
  paused: boolean;
  /** Folders that stay on this device, without slashes at either end. */
  skip: string[];
}

interface Data {
  settings: Settings;
  seed: string;
  secret?: string;
  conflicts: Conflict[];
}

// The main window rather than activeWindow: a popout's timers stop when it closes.
const windowTimers: Timers = {
  setTimeout: (fn, ms) => window.setTimeout(fn, ms),
  clearTimeout: (id: number) => window.clearTimeout(id),
  setInterval: (fn, ms) => window.setInterval(fn, ms),
  clearInterval: (id: number) => window.clearInterval(id),
};

export default class ParleyPortSync extends Plugin {
  data!: Data;
  peer: SyncPeer | null = null;
  private statusEl: HTMLElement | null = null;
  private tab: SettingsTab | null = null;
  private readonly statePath = () => `${this.manifest.dir}/state.json`;

  async onload(): Promise<void> {
    const saved = (await this.loadData()) as Partial<Data> | null;
    this.data = {
      settings: {
        name: Platform.isMobile ? 'Phone' : 'Desktop',
        // Saved settings without the switch: an address means an own relay.
        ownRelay: Boolean(saved?.settings?.relayUrl),
        relayUrl: '',
        maxMB: 100,
        paused: false,
        skip: [],
        ...saved?.settings,
      },
      seed: saved?.seed ?? toBase64(randomBytes(32)),
      secret: saved?.secret,
      conflicts: saved?.conflicts ?? [],
    };
    await this.saveData(this.data);

    this.tab = new SettingsTab(this.app, this);
    this.addSettingTab(this.tab);
    this.statusEl = this.addStatusBarItem();
    this.statusEl.addClass('mod-clickable');
    this.statusEl.onClickEvent(() => this.openStatus());
    this.addRibbonIcon('refresh-cw', 'ParleyPort', () => this.openStatus());
    this.addCommand({ id: 'sync-now', name: t.syncNow, callback: () => this.peer?.sweep() });
    this.addCommand({ id: 'show-conflicts', name: t.showConflicts, callback: () => this.openConflicts() });
    this.addCommand({ id: 'show-status', name: t.showStatus, callback: () => this.openStatus() });
    this.addCommand({
      id: 'show-versions',
      name: t.showVersions,
      checkCallback: (checking) => {
        const file = this.app.workspace.getActiveFile();
        if (!file || !mergeable(file.path)) return false;
        if (!checking) new VersionsModal(this, file).open();
        return true;
      },
    });
    this.registerEvent(
      this.app.workspace.on('file-menu', (menu, file) => {
        if (!(file instanceof TFile) || !mergeable(file.path)) return;
        menu.addItem((item) =>
          item
            .setTitle(t.showVersions)
            .setIcon('history')
            .onClick(() => new VersionsModal(this, file).open()),
        );
      }),
    );

    // A phone puts Obsidian to sleep in the background and the relay socket with it.
    this.registerDomEvent(document, 'visibilitychange', () => {
      if (document.visibilityState === 'visible') void this.peer?.wake();
    });

    this.app.workspace.onLayoutReady(async () => {
      const { vault } = this.app;
      // A copy can go while the plugin is off, and then nothing reports it.
      const open = this.data.conflicts.filter((c) => vault.getAbstractFileByPath(c.copy) instanceof TFile);
      if (open.length !== this.data.conflicts.length) {
        this.data.conflicts = open;
        await this.save();
      }
      const watch = (f: { path: string }, fn: (p: SyncPeer) => Promise<void>) => {
        if (this.peer && f instanceof TFile) void fn(this.peer);
      };
      this.registerEvent(vault.on('create', (f) => watch(f, (p) => p.changed(f.path))));
      this.registerEvent(vault.on('modify', (f) => watch(f, (p) => p.changed(f.path))));
      this.registerEvent(vault.on('delete', (f) => watch(f, (p) => p.deleted(f.path))));
      this.registerEvent(vault.on('rename', (f, old) => watch(f, (p) => p.renamed(old, f.path))));
      await this.connect();
    });
  }

  onunload(): void {
    this.peer?.stop();
  }

  private saveState = debounce((state: SyncState) => void this.app.vault.adapter.write(this.statePath(), JSON.stringify(state)), 1000, true);

  async connect(): Promise<void> {
    this.peer?.stop();
    this.peer = null;
    const { settings } = this.data;
    if (this.data.secret && !settings.paused) {
      let state: SyncState | undefined;
      if (await this.app.vault.adapter.exists(this.statePath())) state = JSON.parse(await this.app.vault.adapter.read(this.statePath())) as SyncState;
      this.peer = await SyncPeer.create({
        relayUrl: settings.ownRelay ? settings.relayUrl : '',
        secret: fromBase64(this.data.secret),
        seed: fromBase64(this.data.seed),
        name: settings.name,
        deployment: Platform.isMobile ? 'obsidian-mobile' : 'obsidian-desktop',
        store: new VaultStore(this.app.vault),
        timers: windowTimers,
        history: new AdapterHistory(this.app.vault.adapter, `${this.manifest.dir}/history`),
        state,
        maxFileBytes: settings.maxMB * (1 << 20),
        skip: (path) => settings.skip.some((f) => path === f || path.startsWith(`${f}/`)),
        onState: (s) => this.saveState(s),
        onConflict: (c) => void this.conflict(c),
        onResolved: (copy) => void this.resolved(copy),
        onStatus: () => this.renderStatus(),
        log: (line) => console.debug(`ParleyPort: ${line}`),
      });
      await this.peer.start();
    }
    this.renderStatus();
  }

  async save(): Promise<void> {
    await this.saveData(this.data);
  }

  async forgetState(): Promise<void> {
    if (await this.app.vault.adapter.exists(this.statePath())) await this.app.vault.adapter.remove(this.statePath());
  }

  private async conflict(c: Conflict): Promise<void> {
    this.data.conflicts = [...this.data.conflicts.filter((x) => x.copy !== c.copy), c];
    await this.save();
    new Notice(t.conflictNotice(c.path, c.copy), 10_000);
    this.renderStatus();
  }

  async resolved(copy: string): Promise<void> {
    this.data.conflicts = this.data.conflicts.filter((c) => c.copy !== copy);
    await this.save();
    this.renderStatus();
  }

  renderStatus(): void {
    this.tab?.renderStatus();
    if (!this.statusEl) return;
    const s = this.peer?.status();
    let text = this.data.secret && this.data.settings.paused ? t.statusPaused : !s ? t.statusOff : !s.connected ? t.statusAway : s.peers.length === 0 ? t.statusAlone : t.statusPeers(s.peers.length);
    if (this.data.conflicts.length) text += t.statusConflicts(this.data.conflicts.length);
    this.statusEl.setText(text);
  }

  openConflicts(): void {
    new ConflictModal(this.app, this).open();
  }

  openStatus(): void {
    if (this.data.conflicts.length) return this.openConflicts();
    new StatusModal(this).open();
  }
}

class StatusModal extends Modal {
  constructor(private readonly plugin: ParleyPortSync) {
    super(plugin.app);
  }

  onOpen(): void {
    const { contentEl } = this;
    this.setTitle(t.statusTitle);
    const s = this.plugin.peer?.status();
    const row = (label: string, value: string) => {
      const r = contentEl.createDiv({ cls: 'parleyport-row' });
      r.createSpan({ text: label, cls: 'parleyport-label' });
      r.createSpan({ text: value });
    };
    row(t.thisDevice, this.plugin.data.settings.name);
    if (!s) {
      contentEl.createEl('p', { text: t.statusOff });
      return;
    }
    row(t.relay, s.connected ? t.connected : t.notConnected);
    row(t.devices, s.peers.length ? s.peers.map((p) => p.name).join(', ') : t.none);
    row(t.lastSync, s.lastSync ? new Date(s.lastSync).toLocaleTimeString() : t.never);
    row(t.files, String(s.files));
    contentEl.createEl('button', { text: t.syncNow, cls: 'mod-cta' }).onclick = () => {
      this.plugin.peer?.sweep();
      this.close();
    };
  }

  onClose(): void {
    this.contentEl.empty();
  }
}
