<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/parleyport-banner-dark.png">
    <img src=".github/assets/parleyport-banner.png" alt="ParleyPort" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/junkerderprovinz/parleyport/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/junkerderprovinz/parleyport/ci.yml?branch=main&label=Build&style=for-the-badge&logo=githubactions&logoColor=white" alt="Build" height="36"></a>&nbsp;
  <a href="https://github.com/junkerderprovinz/parleyport/actions/workflows/style.yml"><img src="https://img.shields.io/github/actions/workflow/status/junkerderprovinz/parleyport/style.yml?branch=main&label=Lint&style=for-the-badge&logo=githubactions&logoColor=white" alt="Lint" height="36"></a>&nbsp;
  <a href="https://hub.docker.com/r/junkerderprovinz/parleyport"><img src="https://img.shields.io/docker/pulls/junkerderprovinz/parleyport?style=for-the-badge&logo=docker&logoColor=white&label=Pulls&color=1d99f3" alt="Docker Pulls" height="36"></a>&nbsp;
  <a href="https://hub.docker.com/r/junkerderprovinz/parleyport"><img src="https://img.shields.io/docker/image-size/junkerderprovinz/parleyport/latest?style=for-the-badge&logo=docker&logoColor=white&label=Size&color=1d99f3" alt="Image Size" height="36"></a>&nbsp;
  <a href="https://github.com/junkerderprovinz/parleyport/pkgs/container/parleyport"><img src="https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-success?style=for-the-badge&logo=linux&logoColor=white" alt="Arch" height="36"></a>&nbsp;
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go" height="36"></a>&nbsp;
  <a href="https://ca.unraid.net/apps/parleyport-1ucelx3086hypv"><img src="https://img.shields.io/badge/Unraid-Template-f15a2c?style=for-the-badge&logo=unraid&logoColor=white" alt="Unraid" height="36"></a>&nbsp;
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-blue?style=for-the-badge&logo=gnu&logoColor=white" alt="License: AGPL-3.0" height="36"></a>
</p>

<p align="center">
ParleyPort is a relay for apps that pair their instances. When two of your instances sit on different networks and neither can reach the other, both dial out to ParleyPort and meet there. It passes their messages on without being able to read them, and it runs as one small container that keeps no accounts and stores nothing. It also keeps your Obsidian vault in sync across your devices, see [Obsidian](#6-obsidian).
</p>

<br>

<p><a id="table-of-contents" href="#table-of-contents"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/table-of-contents-dark.svg"><img src=".github/assets/sections/table-of-contents.svg" alt="Table of Contents" width="100%"></picture></a></p>

1. [Download](#1-download)
2. [Support](#2-support)
3. [What it looks like](#3-what-it-looks-like)
4. [What it does](#4-what-it-does)
5. [Getting started](#5-getting-started)
6. [Obsidian](#6-obsidian)
7. [For app authors](#7-for-app-authors)
8. [How AI is used here](#8-how-ai-is-used-here)

<br>

<p><a id="1-download" href="#1-download"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/1-download-dark.svg"><img src=".github/assets/sections/1-download.svg" alt="1. Download" width="100%"></picture></a></p>

<!-- download-buttons: written by scripts/gen_download_buttons.py -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/group-server-dark.svg"><img src=".github/assets/sections/group-server.svg" alt="Server" width="100%"></picture>
</p>
<p align="center">
  <a href="https://ca.unraid.net/apps/parleyport-1ucelx3086hypv"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(-23.082,-20.153,888.064,285.606))" alt="Install from Unraid&#x27;s Community Applications" width="168.773" height="54.278"></a>
  <a href="https://mos-official.net/apps.html?search=ParleyPort"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(890.918,-20.153,888.064,285.606))" alt="Install from the MOS Hub" width="168.773" height="54.278"></a>
  <a href="#proxmox-ve"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(1804.918,-20.153,888.064,285.606))" alt="Run it on Proxmox VE" width="168.773" height="54.278"></a>
  <a href="#synology"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(2718.918,-20.153,888.064,285.606))" alt="Run it on a Synology NAS" width="168.773" height="54.278"></a>
  <br>
  <a href="#qnap"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(3632.918,-20.153,888.064,285.606))" alt="Run it on a QNAP NAS" width="168.773" height="54.278"></a>
  <a href="#ugreen"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(4546.918,-20.153,888.064,285.606))" alt="Run it on a UGREEN NAS" width="168.773" height="54.278"></a>
  <a href="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/compose.yaml"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(5460.918,-20.153,888.064,285.606))" alt="Download the docker-compose file" width="168.773" height="54.278"></a>
  <a href="https://github.com/junkerderprovinz/parleyport/releases/latest"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(6374.918,-20.153,888.064,285.606))" alt="Download the source archive" width="168.773" height="54.278"></a>
</p>
<br>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/group-plugin-dark.svg"><img src=".github/assets/sections/group-plugin.svg" alt="Plugin" width="100%"></picture>
</p>
<p align="center">
  <a href="https://community.obsidian.md/plugins/parleyport"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(7288.918,-20.153,888.064,285.606))" alt="Install the plugin from Obsidian&#x27;s community catalog" width="168.773" height="54.278"></a>
</p>
<!-- /download-buttons -->

<br>

<p><a id="2-support" href="#2-support"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/2-support-dark.svg"><img src=".github/assets/sections/2-support.svg" alt="2. Support" width="100%"></picture></a></p>

<p align="center">
A one-knight job: I build it, keep it running, work through the issues and add what people ask for, until nothing is missing. It is free, with no accounts, no telemetry, no ads and no paid tier. No asterisk anywhere. Nothing readable ever leaves your own walls. Forged on evenings and weekends, with heart and stubbornness.
</p>

<p align="center">
If it has earned a place on your server or computer, toss a coin to your knight: it helps cover the costs and keeps the project alive. It also makes this knight's heart beat a little faster. Three ways below, whichever suits you.
</p>

<!-- give-buttons: written by scripts/gen_download_buttons.py -->
<p align="center">
  <a href="https://buymeacoffee.com/junkerderprovinz"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(8202.918,-20.153,888.064,285.606))" alt="Buy me a coffee" width="168.773" height="54.278"></a>
  <a href="https://www.paypal.com/donate/?hosted_button_id=76FVV52TKXTUS"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(9116.918,-20.153,888.064,285.606))" alt="PayPal" width="168.773" height="54.278"></a>
  <a href="https://junkerderprovinz.github.io/junkerderprovinz/"><img src="https://raw.githubusercontent.com/junkerderprovinz/parleyport/main/.github/assets/download-buttons/buttons.svg?v=b4061793e2c5#svgView(viewBox(10030.918,-20.153,888.064,285.606))" alt="Donate with crypto" width="168.773" height="54.278"></a>
</p>
<!-- /give-buttons -->

<br>

<p><a id="3-what-it-looks-like" href="#3-what-it-looks-like"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/3-what-it-looks-like-dark.svg"><img src=".github/assets/sections/3-what-it-looks-like.svg" alt="3. What it looks like" width="100%"></picture></a></p>

Its address shows a short page that says what it is, and that is all of ParleyPort a browser sees. The rest is the relay setting in your apps and the container's log.

<p align="center">
  <img src=".github/assets/screenshots/parleyport-1.png" alt="An app's relay settings with Own relay selected and the address of a ParleyPort relay filled in" width="100%">
  <br><em>An app's relay card pointing at your own ParleyPort</em>
</p>

<p align="center">
  <img src=".github/assets/screenshots/parleyport-2.png" alt="A terminal showing the log of the ParleyPort container: the start banner and the line that it is listening on port 8760" width="100%">
  <br><em>The container's log after a start: ready and listening</em>
</p>

<br>

<p><a id="4-what-it-does" href="#4-what-it-does"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/4-what-it-does-dark.svg"><img src=".github/assets/sections/4-what-it-does.svg" alt="4. What it does" width="100%"></picture></a></p>

Apps that use ParleyPort pair their instances with twelve words. Instances on the same network talk directly. Instances on different networks, behind NAT or a firewall that lets nothing in, need a third point both can dial out to, and that point is a relay. ParleyPort groups the connections that present the same relay key, a hash of your twelve words, and passes their messages between them.

- **It cannot read what it carries.** Every message, backup and file between two devices is encrypted with [age](https://age-encryption.org) to the device it is for, with age's post-quantum hybrid keys, and signed by the device that sent it. A relay can neither open a message nor pass it off as another's. Each device's name and an older device's messages are sealed with AES-256-GCM under a key derived from the twelve words, which the relay never sees either.
- **It carries files between your devices when they cannot reach each other.** A backup or a file goes through a bridge, sealed end to end like every message. Your own relay sets no limit. `PARLEYPORT_BRIDGE_RATE`, `PARLEYPORT_BRIDGE_DAILY` and `PARLEYPORT_BRIDGE_MONTHLY` cap the bytes per second and per day for each group and the bytes per month for all of them together, each as a size such as `5MB` or `2GB`. With a daily limit set, the relay tells the devices of a group how much it carried for them today, so an app can show what is left.
- **It helps your devices connect directly.** The devices of a group link up through the relay over [Yggdrasil](https://yggdrasil-network.github.io), which runs inside each app with no service and no admin rights. The relay tells each device its public address, and two devices then try to reach each other straight through their routers. Where that works, their messages and files skip the relay. What still goes through the relay's Yggdrasil node counts against the bridge limits above. `PARLEYPORT_YGGDRASIL=off` turns this off.
- **It keeps nothing.** No accounts, no database and no record of who connects. Client addresses are left out of its log. What any relay can still see is which instances talk and when, which is the reason to run your own.
- **It brings its own certificate.** Give it a domain and it fetches and renews a Let's Encrypt certificate on port 443, with port 80 left closed. Without a domain it serves plain HTTP on port 8760 for a reverse proxy in front.
- **It is small.** A few megabytes for amd64 and arm64, fine on a small VPS while your instances stay at home.

You probably do not need it: these apps use a project relay by default, and an instance that is already reachable from outside can often serve as the relay itself. ParleyPort is for your own relay without putting the app itself on the open internet.

<br>

<p><a id="5-getting-started" href="#5-getting-started"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/5-getting-started-dark.svg"><img src=".github/assets/sections/5-getting-started.svg" alt="5. Getting started" width="100%"></picture></a></p>

On Unraid, install **ParleyPort** from [Community Applications](https://ca.unraid.net/apps/parleyport-1ucelx3086hypv). Anywhere else, for a reverse proxy in front:

```sh
docker run -d --name parleyport -p 8760:8760 -p 8760:8760/udp junkerderprovinz/parleyport:latest
```

The proxy sends `/relay/connect`, `/relay/bridge` and `/relay/ygg` to port 8760 with WebSocket upgrades allowed (in Nginx Proxy Manager, switch on **Websockets Support**). Set `PARLEYPORT_PUBLIC_URL` to the address your instances dial, for example `https://relay.example.org`. If the proxy runs in another container or on another machine, also name it in `PARLEYPORT_TRUSTED_PROXIES`, for example `172.18.0.5`. Failed handshakes then count against the caller and not against the proxy that everyone comes through. For direct connections between devices, also forward UDP on the port your instances dial, 443 for an `https` address, to port 8760/udp of the container. Without it, devices still reach each other through the relay.

To let ParleyPort handle TLS itself instead, set `PARLEYPORT_DOMAIN`, forward port 443 to it and keep its certificates on a volume:

```sh
docker run -d --name parleyport -p 443:443 -p 443:443/udp \
  -e PARLEYPORT_DOMAIN=relay.example.org \
  -v /path/to/parleyport:/var/lib/parleyport \
  junkerderprovinz/parleyport:latest
```

Then, on every instance of the group, open **Settings, Pairing, Relay, Own relay** and enter the address, for example `https://relay.example.org`. The twelve words stay the same, so switching relays needs no new pairing. A relay that ran from the old `knightloader-relay` image can switch images as it is, since ParleyPort still reads its `KL_RELAY_*` variables.

### Other Docker hosts

[compose.yaml](compose.yaml) runs ParleyPort on any Linux server with Docker. Put it in a folder of its own and start it with `docker compose up -d`. The folders are created next to the file.

- **Synology:** see [Synology](#synology) below.
- **QNAP:** see [QNAP](#qnap) below.
- **UGREEN:** see [UGREEN](#ugreen) below.
- **Proxmox:** see [Proxmox VE](#proxmox-ve) below.
- **MOS:** install ParleyPort from the [MOS Hub](https://mos-official.net/apps.html?search=ParleyPort).

### Proxmox VE

ParleyPort runs on Proxmox VE 9.2 in three ways, all tested there. The lightest is a script that installs ParleyPort right in a Debian container. Without the Docker layer it needs less memory and disk, and Proxmox backs it up together with its container. Run it in the shell of the Proxmox host:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/junkerderprovinz/proxmox-apps/main/ct/parleyport.sh)"
```

To update later, run `update` in the container's console.

From the image, Proxmox 9.1 and newer turn the container image into a container of its own. Without the Docker layer, ParleyPort needs less memory and disk, and Proxmox backs it up together with its container. Its data stays in folders under `/srv/parleyport` on the host. Proxmox still calls this a technology preview.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/junkerderprovinz/proxmox-apps/main/image.sh) install parleyport
```

To update, run the same line with `update` in place of `install`. It replaces the container and keeps the folders and the address.

Docker works just as well, nothing is wrong with it. Create a container with Docker using the Community Scripts and start the compose file in it, as under [Other Docker hosts](#other-docker-hosts):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/ct/docker.sh)"
```

For a virtual machine instead, take `vm/docker-vm.sh` from the same place.

### Synology

In Container Manager (DSM 7.2 or newer), open **Project** and click **Create**. Pick a folder for ParleyPort and upload [compose.yaml](compose.yaml). Container Manager does not create missing folders, so create the ones the file names under `volumes` in File Station first.

### QNAP

In Container Station, open **Applications** and click **Create**. Paste [compose.yaml](compose.yaml) and point the folders under `volumes` at a share, for example `/share/Container/parleyport`.

### UGREEN

In the Docker app of UGOS Pro, open **Project** and click **Create**. Pick a folder for ParleyPort and paste [compose.yaml](compose.yaml).

ParleyPort runs as a fixed user and cannot write to folders you create yourself. Add `user: "1026:100"` to the service in the file, with your own user's IDs: `id` over SSH shows them, and the first user on a Synology is usually 1026 in group 100.

<sub>The Synology logo is a trademark of Synology Inc. and the QNAP logo a trademark of QNAP Systems, Inc., both registered in Taiwan and other regions.</sub>

<br>

<p><a id="6-obsidian" href="#6-obsidian"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/6-obsidian-dark.svg"><img src=".github/assets/sections/6-obsidian.svg" alt="6. Obsidian" width="100%"></picture></a></p>

ParleyPort for Obsidian keeps your vault on every device in step as soon as you save. Start a group on one device, type its twelve words on the others, and that is all the setup there is. You need no database, no account and no server of your own.

- When two devices changed the same note while apart, ParleyPort merges both versions line by line. Only when both changed the same line do you get the two versions side by side, and nothing is lost.
- Each device keeps the last fifty versions of every note. "Show versions of this note" lists them, and any one can be put back.
- It works across networks: at home, on mobile data, behind any router.
- Chosen folders can stay out of the sync, and the `.obsidian` folder always does, so settings and plugins stay per device.

To install it, search for ParleyPort under **Settings, Community plugins**. Until it is listed there, download `main.js`, `manifest.json` and `styles.css` from the [latest plugin release](https://github.com/junkerderprovinz/parleyport/releases), the one numbered without a v, into `.obsidian/plugins/parleyport/` in your vault, and turn it on.

**Network use:** the plugin connects to a ParleyPort relay on the internet so your devices can find each other. That is the project relay at `parleyport.halleluja.design` unless you switch on "Own relay" and enter yours. Everything is encrypted on your device before it leaves, so the relay cannot read your notes or their names. It can see which devices of a group are online and how much they send. The plugin collects nothing else and needs no account.

**Donations:** the About section at the end of the settings has buttons for Buy Me a Coffee, PayPal and crypto. The crypto button shows my wallet addresses for Bitcoin, Ethereum and a few other coins to copy. Nothing happens unless you click one of them.

[notes/README.md](notes/README.md) explains how the sync works.

<br>

<p><a id="7-for-app-authors" href="#7-for-app-authors"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/7-for-app-authors-dark.svg"><img src=".github/assets/sections/7-for-app-authors.svg" alt="7. For app authors" width="100%"></picture></a></p>

The other half of ParleyPort is the kit, the client side of the protocol in the folder `kit`. An app that pairs its instances imports it and gets the twelve words, the member keys, the relay client, the group that finds its members on the network or over the relay, and the fortress that puts all of a household's apps under one phrase.

```sh
go get github.com/junkerderprovinz/parleyport@latest
```

The kit shares ParleyPort's version, so an app imports `github.com/junkerderprovinz/parleyport/kit/...` and requires `github.com/junkerderprovinz/parleyport` at the release it wants. [kit/README.md](kit/README.md) lists the packages, and the [release notes](https://github.com/junkerderprovinz/parleyport/releases) say what each version brought for apps.

The folder `notes` holds note sync for Obsidian on the same protocol: a TypeScript client, the Obsidian plugin and a headless peer that stays online for the others. [notes/README.md](notes/README.md) explains how it works.

A plugin without Go code takes part through the two helpers attached to every release, built for linux/amd64 and arm64. `fortress` joins a fortress, lists the members, reads their status, asks one of them for an action and takes one out. `notify` sends a message to the channels in a file and shows and saves those channels with every secret masked. Check what you download against `helpers-sha256sums.txt`:

```sh
base=https://github.com/junkerderprovinz/parleyport/releases/latest/download
curl -fsSL -O "$base/fortress-linux-amd64" -O "$base/helpers-sha256sums.txt"
sha256sum --check --ignore-missing helpers-sha256sums.txt
```

<br>

<p><a id="8-how-ai-is-used-here" href="#8-how-ai-is-used-here"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/sections/8-how-ai-is-used-here-dark.svg"><img src=".github/assets/sections/8-how-ai-is-used-here.svg" alt="8. How AI is used here" width="100%"></picture></a></p>

One knight builds this, and AI is one of the tools I work with, the same way I work with an editor or a compiler. It helps me write code and documentation and it checks my work, and that saves me a good many evenings. It does not make the decisions, though. I read and understand everything before it ships, and if something here breaks, that is on me and not on the tool.

You do not have to take my word for it. The code is open and every release note is written by hand. The issue tracker shows how problems actually get handled, including the ones I got wrong the first time. If you find something that is not right, open an issue and I will look at it.

<br>

Bugs, ideas or feature requests? Please [open a GitHub issue](https://github.com/junkerderprovinz/parleyport/issues).

<br>

<sub>The name ParleyPort, its logo and its branding are not covered by the AGPL-3.0 licence of the code: a fork needs its own name and look.</sub>
