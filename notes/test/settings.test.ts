import { describe, expect, it, vi } from 'vitest';

vi.mock('obsidian', () => ({
  PluginSettingTab: class {
    containerEl = { addClass() {} };
    constructor(
      public app: unknown,
      public plugin: unknown,
    ) {}
  },
  Setting: class {},
  Modal: class {},
  Notice: class {},
  getLanguage: () => 'en',
  requireApiVersion: () => true,
}));

const { SettingsTab } = await import('../src/obsidian/settings');
const { t } = await import('../src/obsidian/i18n');

type Item = { name?: string; heading?: string; items?: Item[]; visible?: boolean | (() => boolean) };

function tab(secret?: string) {
  const settings = { name: 'Laptop', paused: false, skip: [], maxMB: 50, ownRelay: false, relayUrl: '' };
  const plugin = { data: { settings, secret }, manifest: { version: '1.4.5' } };
  return { settings, items: () => (new SettingsTab({ vault: { configDir: '.obsidian' } } as never, plugin as never).getSettingDefinitions() as Item[]) };
}

const flat = (items: Item[]): Item[] => items.flatMap((i) => [i, ...flat(i.items ?? [])]);
const shown = (i: Item) => (typeof i.visible === 'function' ? i.visible() : i.visible !== false);

describe('the settings search', () => {
  it('finds every setting by its name', () => {
    const names = flat(tab().items()).map((i) => i.name);
    for (const name of [t.settingsName, t.pause, t.newGroup, t.join, t.skip, t.maxSize, t.ownRelay, t.relayAddress, t.aboutTitle]) {
      expect(names).toContain(name);
    }
  });

  it('keeps the sections under their headings', () => {
    const headings = tab().items().map((i) => i.heading);
    expect(headings).toEqual(expect.arrayContaining([t.sectionDevice, t.settingsGroup, t.sectionWhat, t.sectionConnection]));
  });

  it('shows the relay address only with an own relay', () => {
    const { settings, items } = tab();
    const relay = () => flat(items()).find((i) => i.name === t.relayAddress)!;
    expect(shown(relay())).toBe(false);
    settings.ownRelay = true;
    expect(shown(relay())).toBe(true);
  });

  it('offers leaving only to a device in a group', () => {
    const leave = (secret?: string) => flat(tab(secret).items()).find((i) => i.name === t.leave)!;
    expect(shown(leave())).toBe(false);
    expect(shown(leave('c2VjcmV0'))).toBe(true);
  });
});
