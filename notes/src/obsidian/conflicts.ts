import { type App, Modal, Setting, TFile } from 'obsidian';
import type { Conflict } from '../sync/engine';
import { t } from './i18n';
import type ParleyPortSync from './main';

const textual = /\.(md|txt|canvas|json|css|js|csv|html?|ya?ml|base)$/i;

/** Both versions side by side, so nothing is decided without seeing it. */
export class ConflictModal extends Modal {
  constructor(app: App, private readonly plugin: ParleyPortSync) {
    super(app);
  }

  onOpen(): void {
    this.modalEl.addClass('parleyport-conflicts');
    void this.render();
  }

  onClose(): void {
    this.contentEl.empty();
  }

  private async render(): Promise<void> {
    const { contentEl, plugin } = this;
    contentEl.empty();
    this.setTitle(t.conflictsTitle);
    if (!plugin.data.conflicts.length) {
      contentEl.createEl('p', { text: t.noConflicts });
      return;
    }
    contentEl.createEl('p', { text: t.conflictHint, cls: 'setting-item-description' });
    for (const c of plugin.data.conflicts) await this.renderOne(c);
  }

  private async renderOne(c: Conflict): Promise<void> {
    const block = this.contentEl.createDiv({ cls: 'parleyport-conflict' });
    block.createEl('h4', { text: c.path });
    const sides = block.createDiv({ cls: 'parleyport-sides' });
    await this.side(sides, `${t.inPlace} · ${c.kept}`, c.path, () => this.keep(c, false));
    await this.side(sides, `${t.copy} · ${c.moved}`, c.copy, () => this.keep(c, true));
    new Setting(block).addButton((b) =>
      b.setButtonText(t.keepBoth).onClick(async () => {
        await this.plugin.resolved(c.copy);
        await this.render();
      }),
    );
  }

  private async side(parent: HTMLElement, label: string, path: string, keep: () => Promise<void>): Promise<void> {
    const col = parent.createDiv({ cls: 'parleyport-side' });
    col.createDiv({ text: label, cls: 'parleyport-side-label' });
    const file = this.app.vault.getAbstractFileByPath(path);
    if (!(file instanceof TFile)) {
      col.createEl('p', { text: t.missing });
      return;
    }
    if (textual.test(path)) col.createEl('pre', { text: await this.app.vault.read(file), cls: 'parleyport-text' });
    else col.createEl('p', { text: t.binaryFile(file.stat.size) });
    new Setting(col).addButton((b) => b.setButtonText(t.keepThis).onClick(keep));
  }

  /** Puts the chosen version in place and lets the copy go; both are ordinary edits that sync. */
  private async keep(c: Conflict, copyWins: boolean): Promise<void> {
    const { vault } = this.app;
    const main = vault.getAbstractFileByPath(c.path);
    const copy = vault.getAbstractFileByPath(c.copy);
    if (copyWins && copy instanceof TFile) {
      const data = await vault.readBinary(copy);
      if (main instanceof TFile) await vault.modifyBinary(main, data);
      else await vault.createBinary(c.path, data);
    }
    if (copy instanceof TFile) await this.app.fileManager.trashFile(copy);
    await this.plugin.resolved(c.copy);
    await this.render();
  }
}
