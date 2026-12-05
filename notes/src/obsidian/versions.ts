import { Modal, Notice, Setting, type TFile } from 'obsidian';
import { fromUtf8 } from '../sync/bytes';
import type { Version } from '../sync/store';
import { t } from './i18n';
import type ParleyPortSync from './main';

const when = (at: number) => new Date(at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });

/** The kept versions of one note: pick one to read it, and put it back if it is the right one. */
export class VersionsModal extends Modal {
  private versions: Version[] = [];
  private picked = 0;

  constructor(
    private readonly plugin: ParleyPortSync,
    private readonly file: TFile,
  ) {
    super(plugin.app);
  }

  onOpen(): void {
    this.modalEl.addClass('parleyport-versions');
    this.setTitle(t.versionsTitle(this.file.basename));
    void this.load();
  }

  onClose(): void {
    this.contentEl.empty();
  }

  private async load(): Promise<void> {
    this.versions = (await this.plugin.peer?.engine.versions(this.file.path)) ?? [];
    await this.render();
  }

  private async render(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();
    const engine = this.plugin.peer?.engine;
    if (!engine || this.versions.length === 0) {
      contentEl.createEl('p', { text: t.noVersions, cls: 'setting-item-description' });
      return;
    }
    const layout = contentEl.createDiv({ cls: 'parleyport-versions-layout' });
    const list = layout.createDiv({ cls: 'parleyport-version-list' });
    this.versions.forEach((v, i) => {
      const item = list.createEl('button', { cls: 'parleyport-version' });
      item.toggleClass('is-active', i === this.picked);
      item.createDiv({ text: when(v.at), cls: 'parleyport-version-time' });
      item.createDiv({ text: i === 0 ? `${v.by} · ${t.current}` : v.by, cls: 'parleyport-version-by' });
      item.onclick = () => {
        this.picked = i;
        void this.render();
      };
    });

    const pane = layout.createDiv({ cls: 'parleyport-version-pane' });
    const v = this.versions[this.picked]!;
    const data = await engine.versionData(v.hash);
    pane.createEl('pre', { text: data ? fromUtf8(data) : t.missing, cls: 'parleyport-text' });
    if (this.picked === 0 || !data) return;
    new Setting(pane).addButton((b) =>
      b
        .setButtonText(t.restore)
        .setCta()
        .onClick(async () => {
          await engine.restore(this.file.path, v.hash);
          new Notice(t.restored(when(v.at)));
          this.close();
        }),
    );
  }
}
