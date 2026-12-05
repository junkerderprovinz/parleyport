# ParleyPort for Obsidian

Your vault on every device, in step as soon as you save. Start a group on one device, type its twelve words on the others, and that is all the setup there is. You need no database, no account and no server of your own.

- When two devices changed the same note while apart, ParleyPort merges both versions line by line. Only when both changed the same line do you get the two versions side by side, and nothing is lost.
- Everything is encrypted on your device before it leaves. The relay passes it on and cannot read it.
- It works across networks: at home, on mobile data, behind any router.
- If you would rather use your own relay, run ParleyPort on your server and switch on "Own relay".

## How it works

Every device joins a group with twelve words, like the other ParleyPort apps. The words never leave the device: the relay only sees a key derived from them, and every frame is sealed with AES-256-GCM under another key the relay cannot compute. Calls between devices are also sealed with [age](https://age-encryption.org) to the one device they are for, using its post-quantum hybrid key (ML-KEM-768 with X25519), and signed with the sender's Ed25519 key.

For each file, a device keeps the hash of its content and a version vector. Devices never push to each other. A device that changes something tells the others, and each of them pulls what is new, checks the hash and writes the file. Nothing a peer sends can change a device unless that device asked for it.

- Edits reach the other devices within a second or two while they are online.
- When two versions of a note do not know about each other, every device merges them line by line against the last version both had, and arrives at the same result. Where both changed the same lines, every device keeps the same version in place and puts the other next to it as `Note (conflict Phone 3fa2c1).md`. The plugin shows both side by side and lets you keep one or both. Attachments and other files are never merged.
- If one device deletes a note while another edits it, the edit survives.
- Renames move the file on the other devices without fetching it again.
- Attachments travel like notes, in chunks of 4 MB, up to a limit you set.
- Deleted files go to the vault's `.trash` folder, so a sync never removes anything for good.
- The `.obsidian` folder is not synced, so settings and plugins stay per device.

Devices only meet when they are online at the same time. To bridge the gaps, run the headless peer on a machine that is always on. It holds a copy of the vault and passes changes along.

## Layout

- `src/sync` is the sync itself: keys, the relay client, the engine and its version vectors. It has no Obsidian code, so another notes app can use it as it is.
- `src/obsidian` is the Obsidian plugin on top of it.
- `headless` is the headless peer, a small Node program with a status page.
- `interop` is a Go program built from the kit. It writes `test/vectors.json`, the keys, seals and signatures the TypeScript side has to reproduce byte for byte, and joins a test group as a Go member for the live tests.

## Install the prototype

Build it with `npm ci && npm run build`. Then copy `main.js`, `manifest.json` and `styles.css` into `.obsidian/plugins/parleyport/` in your vault and turn the plugin on. Under **Settings, ParleyPort**, start a new group on the first device and type its twelve words into the others.

The default relay is the ParleyPort project relay. You can enter your own relay address instead.

On a phone, Obsidian pauses in the background. The plugin reconnects and catches up when you open the app again.

## Headless peer

```
docker build -t parleyport-notes .
docker run -d --name parleyport-notes \
  -e PARLEYPORT_NOTES_WORDS="your twelve words" \
  -e PARLEYPORT_NOTES_NAME="Server" \
  -v /path/to/data:/data -p 8080:8080 parleyport-notes
```

The vault lands in `/data/vault`. Port 8080 serves a status page with the files, the devices online, conflicts and a log, where you can change a note as if from another device. It has no login, so keep it on your own network. `PARLEYPORT_NOTES_RELAY` sets another relay.

## Development

`npm test` runs the tests. The relay and protocol tests build `cmd/parleyport` and `interop` from this repository and need Go. To write the vectors again:

```
cd interop && go run .
```
