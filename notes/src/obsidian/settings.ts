import { type App, Modal, Notice, PluginSettingTab, Setting, type SettingDefinitionItem, requireApiVersion } from 'obsidian';
import { fromBase64, toBase64 } from '../sync/bytes';
import { newSecret, phraseToSecret, secretToPhrase } from '../sync/phrase';
import { CRYPTO_COINS } from './donate';
import { qrPath } from './qr';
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

interface Row {
  name: string;
  desc?: string;
  aliases?: string[];
  searchable?: boolean;
  visible?: () => boolean;
  draw: (s: Setting) => void;
}

interface Section {
  heading?: string;
  rows: Row[];
}

// A row of its own markup, such as the header or the word list, drawn into the setting's element.
function block(s: Setting, ...cls: string[]): HTMLElement {
  s.settingEl.empty();
  s.settingEl.addClass('pp-block', ...cls);
  return s.settingEl;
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
    this.containerEl.addClass('parleyport-settings');
  }

  // Obsidian 1.13 and later build the tab and its search entries from these.
  getSettingDefinitions(): SettingDefinitionItem[] {
    return this.sections().flatMap(({ heading, rows }): SettingDefinitionItem[] => {
      const items = rows.map(({ draw, ...row }) => ({ ...row, render: (s: Setting) => draw(s) }));
      return heading ? [{ type: 'group' as const, heading, items }] : items;
    });
  }

  display(): void {
    const { containerEl } = this;
    containerEl.empty();
    for (const { heading, rows } of this.sections()) {
      if (heading) new Setting(containerEl).setName(heading).setHeading();
      for (const row of rows) if (row.visible?.() !== false) row.draw(new Setting(containerEl));
    }
  }

  private redraw(): void {
    if (requireApiVersion('1.13.0')) this.update();
    else this.display();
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

  private sections(): Section[] {
    const { plugin } = this;
    const { settings } = plugin.data;
    const inGroup = () => Boolean(plugin.data.secret);
    const noGroup = () => !plugin.data.secret;
    return [
      { rows: [{ name: 'ParleyPort', searchable: false, draw: (s) => this.header(s) }] },
      {
        heading: t.sectionDevice,
        rows: [
          {
            name: t.settingsName,
            desc: t.settingsNameHint,
            draw: (s) =>
              s
                .setName(t.settingsName)
                .setDesc(t.settingsNameHint)
                .addText((x) =>
                  x.setValue(settings.name).onChange(async (v) => {
                    settings.name = v.trim() || settings.name;
                    await plugin.save();
                  }),
                ),
          },
          {
            name: t.pause,
            desc: t.pauseHint,
            draw: (s) =>
              s
                .setName(t.pause)
                .setDesc(t.pauseHint)
                .addToggle((x) =>
                  x.setValue(settings.paused).onChange(async (v) => {
                    settings.paused = v;
                    await plugin.save();
                    await plugin.connect();
                  }),
                ),
          },
        ],
      },
      {
        heading: t.settingsGroup,
        rows: [
          // One intro row for both states, so the first row of the group is never hidden and Obsidian draws no rule above it.
          {
            name: t.settingsGroup,
            searchable: false,
            draw: (s) => this.lead(s, inGroup() ? t.settingsGroupIn : t.settingsGroupNone),
          },
          { name: t.newGroup, desc: t.newGroupHint, visible: noGroup, draw: (s) => this.newGroup(s) },
          { name: t.join, desc: t.joinHint, visible: noGroup, draw: (s) => this.join(s) },
          { name: t.wordsTitle, desc: t.wordsWarning, visible: inGroup, draw: (s) => this.wordsToggle(s) },
          { name: t.copyWords, searchable: false, visible: () => inGroup() && this.showWords, draw: (s) => this.words(s) },
          { name: t.leave, desc: t.leaveHint, visible: inGroup, draw: (s) => this.leave(s) },
        ],
      },
      {
        heading: t.sectionWhat,
        rows: [
          {
            name: t.skip,
            desc: t.skipHint(this.app.vault.configDir),
            draw: (s) =>
              s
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
                ),
          },
          {
            name: t.maxSize,
            desc: t.maxSizeHint,
            draw: (s) =>
              s
                .setName(t.maxSize)
                .setDesc(t.maxSizeHint)
                .addText((x) =>
                  x.setValue(String(settings.maxMB)).onChange(async (v) => {
                    const n = Number(v);
                    if (n > 0) settings.maxMB = n;
                    await plugin.save();
                  }),
                ),
          },
        ],
      },
      {
        heading: t.sectionConnection,
        rows: [
          {
            name: t.ownRelay,
            desc: t.ownRelayHint,
            draw: (s) =>
              s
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
                    this.redraw();
                  }),
                ),
          },
          {
            name: t.relayAddress,
            desc: t.relayAddressHint,
            visible: () => settings.ownRelay,
            draw: (s) =>
              s
                .setName(t.relayAddress)
                .setDesc(t.relayAddressHint)
                .addText((x) =>
                  x.setPlaceholder('wss://relay.example.org').setValue(settings.relayUrl).onChange(async (v) => {
                    settings.relayUrl = v.trim();
                    await plugin.save();
                  }),
                ),
          },
        ],
      },
      { rows: [{ name: t.aboutTitle, desc: t.aboutBody, aliases: ['donate', 'coffee', 'PayPal', 'crypto'], draw: (s) => this.about(s) }] },
    ];
  }

  private header(s: Setting): void {
    this.shown ||= JSON.stringify(this.plugin.data.settings);
    const head = block(s, 'pp-head');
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
    this.renderStatus();
  }

  private lead(s: Setting, text: string): void {
    block(s).createEl('p', { text, cls: 'pp-lead' });
  }

  private newGroup(s: Setting): void {
    s.setName(t.newGroup)
      .setDesc(t.newGroupHint)
      .addButton((b) =>
        b.setButtonText(t.newGroupButton).setCta().onClick(async () => {
          await this.joinWith(newSecret().secret);
          this.showWords = true;
          this.redraw();
        }),
      );
  }

  private join(s: Setting): void {
    s.setName(t.join)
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
          this.redraw();
        }),
      );
  }

  private wordsToggle(s: Setting): void {
    s.setName(t.wordsTitle)
      .setDesc(t.wordsWarning)
      .addButton((b) => {
        b.setButtonText(this.showWords ? t.hideWords : t.showWords).onClick(() => {
          this.showWords = !this.showWords;
          this.redraw();
        });
        b.buttonEl.setAttr('aria-expanded', String(this.showWords));
      });
  }

  private words(s: Setting): void {
    const secret = this.plugin.data.secret;
    if (!secret) return;
    const el = block(s);
    const phrase = secretToPhrase(fromBase64(secret));
    const list = el.createEl('ol', { cls: 'pp-words' });
    for (const word of phrase.split(' ')) list.createEl('li', { text: word });
    const button = el.createDiv({ cls: 'pp-words-actions' }).createEl('button', { text: t.copyWords });
    button.onclick = () => void copy(button, phrase);
  }

  private leave(s: Setting): void {
    const { plugin } = this;
    s.setName(t.leave)
      .setDesc(t.leaveHint)
      .addButton((b) =>
        b.setButtonText(t.leaveButton).setWarning().onClick(async () => {
          plugin.data.secret = undefined;
          await plugin.save();
          await plugin.forgetState();
          await plugin.connect();
          this.showWords = false;
          this.redraw();
        }),
      );
  }

  private about(s: Setting): void {
    const card = block(s, 'pp-about');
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
    // Black on white in every theme, because many wallet scanners cannot read an inverted code.
    const { path, extent } = qrPath(this.network.address);
    const qr = contentEl.createSvg('svg', {
      cls: 'pp-qr',
      attr: { viewBox: `0 0 ${extent} ${extent}`, 'shape-rendering': 'crispEdges', 'aria-hidden': 'true' },
    });
    qr.createSvg('rect', { attr: { width: extent, height: extent, fill: '#ffffff' } });
    qr.createSvg('path', { attr: { d: path, fill: '#000000' } });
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
