import { type App, Notice, PluginSettingTab, Setting } from 'obsidian';
import { fromBase64, toBase64 } from '../sync/bytes';
import { newSecret, phraseToSecret, secretToPhrase } from '../sync/phrase';
import { t } from './i18n';
import type ParleyPortSync from './main';

export class SettingsTab extends PluginSettingTab {
  private showWords = false;
  private typed = '';
  private shown = '';

  constructor(app: App, private readonly plugin: ParleyPortSync) {
    super(app, plugin);
  }

  display(): void {
    const { containerEl, plugin } = this;
    const { settings } = plugin.data;
    containerEl.empty();
    this.shown ||= JSON.stringify(settings);

    new Setting(containerEl)
      .setName(t.settingsName)
      .setDesc(t.settingsNameHint)
      .addText((x) =>
        x.setValue(settings.name).onChange(async (v) => {
          settings.name = v.trim() || settings.name;
          await plugin.save();
        }),
      );

    new Setting(containerEl)
      .setName(t.settingsRelay)
      .setDesc(t.settingsRelayHint)
      .addText((x) =>
        x.setPlaceholder('wss://parleyport.halleluja.design').setValue(settings.relayUrl).onChange(async (v) => {
          settings.relayUrl = v.trim();
          await plugin.save();
        }),
      );

    new Setting(containerEl)
      .setName(t.maxSize)
      .setDesc(t.maxSizeHint)
      .addText((x) =>
        x.setValue(String(settings.maxMB)).onChange(async (v) => {
          const n = Number(v);
          if (n > 0) settings.maxMB = n;
          await plugin.save();
        }),
      );

    new Setting(containerEl).setName(t.settingsGroup).setHeading();

    if (!plugin.data.secret) {
      containerEl.createEl('p', { text: t.settingsGroupNone, cls: 'setting-item-description' });
      new Setting(containerEl)
        .setName(t.newGroup)
        .setDesc(t.newGroupHint)
        .addButton((b) =>
          b.setButtonText(t.newGroup).setCta().onClick(async () => {
            await this.joinWith(newSecret().secret);
            this.showWords = true;
            this.display();
          }),
        );
      new Setting(containerEl)
        .setName(t.join)
        .setDesc(t.joinHint)
        .addTextArea((x) => x.setPlaceholder('abandon ability able …').onChange((v) => (this.typed = v)))
        .addButton((b) =>
          b.setButtonText(t.join).onClick(async () => {
            let secret: Uint8Array;
            try {
              secret = phraseToSecret(this.typed);
            } catch {
              new Notice(t.badWords);
              return;
            }
            await this.joinWith(secret);
            this.display();
          }),
        );
      return;
    }

    containerEl.createEl('p', { text: t.settingsGroupIn, cls: 'setting-item-description' });
    const words = new Setting(containerEl).addButton((b) =>
      b.setButtonText(this.showWords ? t.hideWords : t.showWords).onClick(() => {
        this.showWords = !this.showWords;
        this.display();
      }),
    );
    if (this.showWords) {
      words.setName(secretToPhrase(fromBase64(plugin.data.secret))).setDesc(t.wordsWarning);
      words.nameEl.addClass('parleyport-words');
    }
    new Setting(containerEl)
      .setName(t.leave)
      .setDesc(t.leaveHint)
      .addButton((b) =>
        b.setButtonText(t.leave).setWarning().onClick(async () => {
          plugin.data.secret = undefined;
          await plugin.save();
          await plugin.forgetState();
          await plugin.connect();
          this.display();
        }),
      );
  }

  hide(): void {
    const { settings } = this.plugin.data;
    // The name rides in the announce and the relay in the dial, so either change needs a new connection.
    if (this.shown && this.shown !== JSON.stringify(settings)) void this.plugin.connect();
    this.shown = '';
  }

  private async joinWith(secret: Uint8Array): Promise<void> {
    this.plugin.data.secret = toBase64(secret);
    await this.plugin.save();
    await this.plugin.forgetState();
    await this.plugin.connect();
  }
}
