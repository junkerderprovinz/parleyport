import { type App, Modal, Notice, PluginSettingTab, Setting } from 'obsidian';
import { fromBase64, toBase64 } from '../sync/bytes';
import { newSecret, phraseToSecret, secretToPhrase } from '../sync/phrase';
import { CRYPTO_COINS } from './donate';
import { t } from './i18n';
import type ParleyPortSync from './main';
import { BITCOIN_SVG, COFFEE_SVG, LOGO_SVG, PAYPAL_SVG } from './marks';

const repo = 'https://github.com/junkerderprovinz/parleyport';
const relaySetup = `${repo}#5-getting-started`;
const coffeeUrl = 'https://buymeacoffee.com/junkerderprovinz';
const paypalUrl = 'https://www.paypal.com/donate/?hosted_button_id=76FVV52TKXTUS';

function svg(markup: string): Element {
  const el = document.importNode(new DOMParser().parseFromString(markup, 'image/svg+xml').documentElement, true);
  el.setAttribute('aria-hidden', 'true');
  return el;
}

async function copy(button: HTMLButtonElement, text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
  const label = button.getText();
  button.setText(t.copied);
  window.setTimeout(() => button.setText(label), 1500);
}

export class SettingsTab extends PluginSettingTab {
  private showWords = false;
  private typed = '';
  private shown = '';
  private pill: HTMLElement | null = null;
  private meta: HTMLElement | null = null;
  private syncButton: HTMLButtonElement | null = null;

  constructor(app: App, private readonly plugin: ParleyPortSync) {
    super(app, plugin);
  }

  display(): void {
    const { containerEl, plugin } = this;
    const { settings } = plugin.data;
    containerEl.empty();
    containerEl.addClass('parleyport-settings');
    this.shown ||= JSON.stringify(settings);

    this.header(containerEl);

    new Setting(containerEl).setName(t.sectionDevice).setHeading();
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
      .setName(t.pause)
      .setDesc(t.pauseHint)
      .addToggle((x) =>
        x.setValue(settings.paused).onChange(async (v) => {
          settings.paused = v;
          await plugin.save();
          await plugin.connect();
        }),
      );

    new Setting(containerEl).setName(t.settingsGroup).setHeading();
    if (plugin.data.secret) this.inGroup(containerEl);
    else this.noGroup(containerEl);

    new Setting(containerEl).setName(t.sectionWhat).setHeading();
    new Setting(containerEl)
      .setName(t.skip)
      .setDesc(t.skipHint(this.app.vault.configDir))
      .setClass('pp-join')
      .addTextArea((x) =>
        x.setPlaceholder(t.skipPlaceholder).setValue(settings.skip.join('\n')).onChange(async (v) => {
          settings.skip = v
            .split('\n')
            .map((l) => l.trim().replace(/^\/+|\/+$/g, ''))
            .filter((l) => l !== '');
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

    new Setting(containerEl).setName(t.sectionConnection).setHeading();
    new Setting(containerEl)
      .setName(t.ownRelay)
      .setDesc(
        createFragment((f) => {
          f.appendText(`${t.ownRelayHint} `);
          f.createEl('a', { text: t.ownRelaySetup, href: relaySetup, cls: 'pp-inline' });
        }),
      )
      .addToggle((x) =>
        x.setValue(settings.ownRelay).onChange(async (v) => {
          settings.ownRelay = v;
          await plugin.save();
          this.display();
        }),
      );
    if (settings.ownRelay) {
      new Setting(containerEl)
        .setName(t.relayAddress)
        .setDesc(t.relayAddressHint)
        .addText((x) =>
          x.setPlaceholder('wss://relay.example.org').setValue(settings.relayUrl).onChange(async (v) => {
            settings.relayUrl = v.trim();
            await plugin.save();
          }),
        );
    }

    this.about(containerEl);
    this.renderStatus();
  }

  hide(): void {
    const before = this.shown ? (JSON.parse(this.shown) as typeof this.plugin.data.settings) : null;
    const now = this.plugin.data.settings;
    this.shown = '';
    this.pill = this.meta = this.syncButton = null;
    // The name rides in the announce and the relay in the dial, so a change needs a new connection.
    if (!before || JSON.stringify(before) === JSON.stringify(now)) return;
    const letIn = before.skip.some((f) => !now.skip.includes(f));
    void this.plugin.connect().then(() => {
      if (letIn) this.plugin.peer?.engine.pullAgain();
    });
  }

  /** Brings the header in line with the connection, while the tab is open. */
  renderStatus(): void {
    const { pill, meta, syncButton, plugin } = this;
    if (!pill || !meta || !syncButton) return;
    const s = plugin.peer?.status();
    const time = s?.lastSync ? new Date(s.lastSync).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : null;
    let state = 'none';
    let label = t.pillOff;
    let line: string[] = [];
    if (plugin.data.secret && plugin.data.settings.paused) {
      label = t.pillPaused;
    } else if (s && !s.connected) {
      state = 'offline';
      label = t.pillAway;
      line = [...(time ? [t.lastSyncAt(time)] : []), t.retrying];
    } else if (s) {
      state = s.peers.length ? 'online' : 'none';
      label = s.peers.length ? t.pillPeers(s.peers.length) : t.pillAlone;
      line = [...(s.peers.length ? [s.peers.map((p) => p.name).join(', ')] : []), ...(time ? [t.lastSyncAt(time)] : []), t.fileCount(s.files)];
    }
    pill.dataset.state = state;
    pill.setText(label);
    meta.setText(line.join(' · '));
    meta.toggle(line.length > 0);
    syncButton.toggle(Boolean(s?.connected));
  }

  private header(el: HTMLElement): void {
    const head = el.createDiv({ cls: 'pp-head' });
    head.createDiv({ cls: 'pp-logo' }).append(svg(LOGO_SVG));
    const title = head.createDiv({ cls: 'pp-title' });
    const name = title.createDiv({ cls: 'pp-name', text: 'ParleyPort ' });
    name.createSpan({ cls: 'pp-version', text: this.plugin.manifest.version });
    title.createDiv({ cls: 'pp-claim', text: t.claim });
    this.meta = title.createDiv({ cls: 'pp-meta' });
    const box = head.createDiv({ cls: 'pp-statusbox' });
    this.pill = box.createSpan({ cls: 'pp-status', attr: { role: 'status' } });
    this.syncButton = box.createEl('button', { text: t.syncNow });
    this.syncButton.onclick = () => this.plugin.peer?.sweep();
  }

  private noGroup(el: HTMLElement): void {
    el.createEl('p', { text: t.settingsGroupNone, cls: 'pp-lead' });
    new Setting(el)
      .setName(t.newGroup)
      .setDesc(t.newGroupHint)
      .addButton((b) =>
        b.setButtonText(t.newGroupButton).setCta().onClick(async () => {
          await this.joinWith(newSecret().secret);
          this.showWords = true;
          this.display();
        }),
      );
    new Setting(el)
      .setName(t.join)
      .setDesc(t.joinHint)
      .setClass('pp-join')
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
  }

  private inGroup(el: HTMLElement): void {
    const { plugin } = this;
    el.createEl('p', { text: t.settingsGroupIn, cls: 'pp-lead' });
    new Setting(el)
      .setName(t.wordsTitle)
      .setDesc(t.wordsWarning)
      .addButton((b) => {
        b.setButtonText(this.showWords ? t.hideWords : t.showWords).onClick(() => {
          this.showWords = !this.showWords;
          this.display();
        });
        b.buttonEl.setAttr('aria-expanded', String(this.showWords));
      });
    if (this.showWords && plugin.data.secret) {
      const phrase = secretToPhrase(fromBase64(plugin.data.secret));
      const list = el.createEl('ol', { cls: 'pp-words' });
      for (const word of phrase.split(' ')) list.createEl('li', { text: word });
      const button = el.createDiv({ cls: 'pp-words-actions' }).createEl('button', { text: t.copyWords });
      button.onclick = () => void copy(button, phrase);
    }
    new Setting(el)
      .setName(t.leave)
      .setDesc(t.leaveHint)
      .addButton((b) =>
        b.setButtonText(t.leaveButton).setWarning().onClick(async () => {
          plugin.data.secret = undefined;
          await plugin.save();
          await plugin.forgetState();
          await plugin.connect();
          this.showWords = false;
          this.display();
        }),
      );
  }

  private about(el: HTMLElement): void {
    const card = el.createEl('section', { cls: 'pp-about' });
    new Setting(card).setName(t.aboutTitle).setHeading();
    card.createEl('p', { text: t.aboutBody });
    card.createEl('p', { text: t.aboutCoffee });
    const give = card.createDiv({ cls: 'pp-give' });

    const coffee = give.createEl('button', { cls: 'coffee', attr: { 'aria-label': t.coffeeButton } });
    coffee.createSpan({ cls: 'art' }).append(svg(COFFEE_SVG));
    coffee.onclick = () => window.open(coffeeUrl);

    const brand = (cls: string, mark: string, name: string, onclick: () => void) => {
      const b = give.createEl('button', { cls, attr: { 'aria-label': name } });
      b.createSpan({ cls: 'mark' }).append(svg(mark));
      b.createSpan({ cls: 'text' }).createSpan({ cls: 'name', text: name });
      b.onclick = onclick;
    };
    brand('paypal', PAYPAL_SVG, t.paypal, () => window.open(paypalUrl));
    brand('bitcoin', BITCOIN_SVG, t.crypto, () => new CryptoModal(this.app).open());

    const links = card.createEl('p', { cls: 'pp-links' });
    links.createEl('a', { text: t.sourceCode, href: repo });
    links.appendText(' · ');
    links.createEl('a', { text: t.reportBug, href: `${repo}/issues` });
  }

  private async joinWith(secret: Uint8Array): Promise<void> {
    this.plugin.data.secret = toBase64(secret);
    await this.plugin.save();
    await this.plugin.forgetState();
    await this.plugin.connect();
  }
}

class CryptoModal extends Modal {
  private coin = CRYPTO_COINS[0]!;
  private network = this.coin.networks[0]!;

  onOpen(): void {
    this.setTitle(t.cryptoTitle);
    this.render();
  }

  private render(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass('parleyport-crypto');
    contentEl.createEl('p', { text: t.cryptoIntro, cls: 'pp-lead' });
    new Setting(contentEl).setName(t.cryptoCoin).addDropdown((d) => {
      for (const c of CRYPTO_COINS) d.addOption(c.id, c.name === c.symbol ? c.name : `${c.name} (${c.symbol})`);
      d.setValue(this.coin.id).onChange((id) => {
        this.coin = CRYPTO_COINS.find((c) => c.id === id) ?? this.coin;
        this.network = this.coin.networks[0]!;
        this.render();
      });
    });
    new Setting(contentEl).setName(t.cryptoNetwork).addDropdown((d) => {
      for (const n of this.coin.networks) d.addOption(n.id, n.name);
      d.setValue(this.network.id).onChange((id) => {
        this.network = this.coin.networks.find((n) => n.id === id) ?? this.network;
        this.render();
      });
    });
    const row = contentEl.createDiv({ cls: 'pp-address' });
    row.createEl('code', { text: this.network.address });
    const button = row.createEl('button', { text: t.copyWords, cls: 'mod-cta' });
    button.onclick = () => void copy(button, this.network.address);
    if (this.network.noTag) contentEl.createEl('p', { text: t.cryptoNoTag, cls: 'pp-lead' });
  }

  onClose(): void {
    this.contentEl.empty();
  }
}
