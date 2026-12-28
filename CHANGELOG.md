# Changelog

## 0.2.7 (2026-12-27)

- **Full-bleed smoked-glass redesign for Mac and iPhone**: the atmospheric backdrop now fills the entire Mac window (with a hidden title bar, floating smoked-glass left icon rail, and live top status bar) and iPhone screen (with a floating smoked-glass bottom tab bar).
- **Selectable atmospheric backdrops**: switch between **Sunset Dusk**, **Covee Bay**, and **Alpine Dawn** from the top-right palette button or Settings, with translucent smoked-glass cards and luminous 1pt hairline borders that let the horizon glow through.
- **Studio hardware artwork & live Mac telemetry column**: each Connections card shows a studio-lit transparent hardware cutout (MacBook Pro, Mac Studio, Mac mini, iMac, server tower, iPhone, iPad), top-left `Direct` / `Relayed` / `This Mac` status, and a clean 3-line footer. On Mac, a frosted right-hand Covee network panel shows live peer status, quick refresh, one-click admin console access, and stacked Remote control and Exit node shortcuts.

## 0.2.6 (2026-12-27)

- **Redesigned Devices gallery on Mac, iPhone and iPad**: devices appear as frosted glass tiles with tailored hardware illustrations, live status dots, role badges (exit nodes, subnet routes, relayed connections and network SSH), a Grid/List toggle, sorting (online first or by name), search and network filters, and one-tap quick actions from each tile's menu.
- **Redesigned device detail sheet**: tapping any device opens a clean action sheet with live readiness indicators for Mac control, terminal and screen sharing, direct/relayed path status, and tap-to-copy addresses.
- **Unified visual polish**: Network and Settings share the same translucent bay-tinted backdrop and frosted panels across Mac and iPhone, with tap-to-copy overlay addresses and an online device count in the Mac sidebar.

## 0.2.2 (2026-12-25)

- Pairing works when you are away from the Mac: the phone signs in once with the Mac's **user name and password** — the same account as its login window — over the encrypted network, and is remembered after that. Allow on the Mac stays as the tap when you are there; the pairing code stays as a spare. Wrong names or passwords are answered alike, and repeated failures have to wait, like any login.
- A Mac that cannot start showing its screen — Screen Recording not granted yet — now tells the phone why, instead of leaving it on Connecting with no word. The message names the permission and where to grant it.

## 0.2.1 (2026-12-24)

- Pairing a phone with a Mac is now one tap: on the phone, **Ask the Mac** lets the Mac offer an **Allow** button in its Settings, and that's the whole exchange — the keys travel over the network and are remembered on both devices. The pairing code can still be typed instead, for when no one is at the Mac. Only the Mac's owner can allow it, so the tap carries the same authority the code did.
- Fixed **This Mac is already being controlled** appearing when nobody was controlling it. A connection that opened but never finished pairing (an abandoned attempt, or a device scanning the network) held the Mac's one control slot until the app was restarted; now a connection only takes the slot once it has paired. A real takeover asks first — the phone in use gets a clear notice and stops.
- A control session ends by itself when the phone really goes away. Before, a phone that lost Wi-Fi or slept kept the Mac's control slot open for minutes while the connection lingered in the system; Covee now watches for its heartbeats and lets go within seconds, so the Mac is yours again and another phone can take over.
- When a second phone wants to control a Mac that is already being controlled, it now offers **Take over** instead of only a notice. The other phone is told the session moved.
- **Covee for Mac updates itself.** **Check for Updates…** now downloads the new version, checks the project's signature, installs it over the app and starts it — no disk image to open, nothing to drag into Applications, and your networks and pairings stay as they were. It works whether you installed Covee from the disk image or with Homebrew. **Settings → Updates** shows the running version and has **Check for updates automatically**, off until you turn it on; when it is on, Covee looks once a day and asks before installing. Install 0.2.1 by hand once — 0.2.0 and earlier could only point you at the download — and every version after it arrives in place.
- The Mac and iPhone apps have been redrawn: the indigo of covee.io instead of the default system blue, one card style for every section, status that reads as a statement rather than a form, and a Settings page you can scan. On iPhone the pairing code no longer runs off the screen, the Mac's **Allow** button is the first thing you see when a phone asks, and the control panels fit a short screen with buttons big enough to hit.

## 0.2.0 (2026-12-24)

- Mac streaming is new in this version: 0.1.6's **Share this Mac** viewer is replaced by the control session below. Share the Mac again from Settings and pair the phone once more; the old pairing code no longer works.
- Covee for iPhone and iPad can control your Mac: its screen arrives as a live video stream, and your taps, drags, scrolling and typing steer it. On the Mac, turn on **Let my iPhone or iPad control this Mac** in Settings and type the pairing code into Covee on the phone once. The stream is shaped for speed: only the newest frame is kept, scrolling carries on after your fingers lift, text is typed exactly as entered, and the Mac's own cursor is shown. While you use the Mac yourself, the phone stands down; a phone viewing the Mac keeps it awake.
- While controlling a Mac, **Fit app** shows just the app you are working in, sized for the phone, instead of the whole desktop. Covee follows the app you switch to; turning it off shows the whole screen again.
- `covee setup` and `covee status` check from your computer that the server answers on UDP 3478, which devices need to connect to each other directly. Before, a network whose router or cloud firewall let only TCP 443 through looked healthy, while everything between two devices in different places went through the server's relay, slow enough at times to drop a terminal or a shared screen. Both now say when the port doesn't answer and what to open.
- Covee for Mac and iPhone show how they reach each device: its page says **Direct** or **Through the network's relay** once there is traffic to it, and a relayed device is marked **Relayed** in the list. Before, a device reached only through the relay looked like any other, so a slow or dropping terminal or shared screen gave no hint that the two devices had found no direct route to each other.

## 0.1.5 (2026-12-05)

- Covee for Mac and iPhone can be connected to several networks at the same time: up to eight on a Mac, two on an iPhone. Each network under **Your networks** has its own **Connect** and **Leave**, the devices are listed by network, and the device uses one exit node, chosen among those of all its networks. Networks you already use need no new sign-in. Before, connecting to a network left the one in use.
- When two networks use the same address for different devices, Covee reaches the device of the network connected later at another address, shown in the app, and the device's name works as always.
- `covee setup` gives every new network its own range of device addresses, shown in the summary and in `covee status`, so a device connected to several networks at once doesn't meet the same address in two of them. Networks you already have keep their addresses, through `covee update` too.
- What Covee remembers about a device for the terminal and screen sharing (the SSH identity it accepted, user names, a saved screen sharing password) is kept per network. Two networks number their devices alike, so before, a device in one network could be offered what was saved for a device in another. What was saved before stays with the network used last.
- The admin console's **Access** page lists who can reach what as rules in plain words. Each common choice is a switch (everyone's devices reach each other, people reach their own devices, everyone reaches servers, everyone may use exit nodes), and **Add a rule** makes your own: who, what they reach, and on which ports. Before, a rule had to be written into the policy text by hand; the text is still there, as the page's second tab. `covee update` brings the new console to a network.
- The console's **Home** page says what needs an administrator: a device waiting for approval of an exit node or a local network, a network whose devices can't reach each other yet, and devices whose sign-in expired. **Devices** filters by the same, a new **Settings** page shows what the network is and the `covee` command for each thing that changes on the server, and the console names the network it manages, in Covee's colours.
- On iPhone and iPad, a shared screen takes your touches and typing. Before, Covee showed the other device's screen but passed on no tap, drag, scroll or key. A capital letter or a symbol from the iPhone keyboard is sent with Shift, as a keyboard with keys sends it, and every step of a scroll is sent whole.

## 0.1.4 (2026-11-20)

- A device whose key expired works again for everyone as soon as you sign it in again. Before, the other devices kept treating it as expired and dropped its traffic until they reconnected, so a gateway, an in-network console or a server could stay out of reach for days after a routine sign-in. `covee update` brings the fix to a network.
- `covee status` says when it can't reach the server, instead of reporting the console, gateway and hosts devices as not running. A network with a gateway also gets a reminder to check the Covee app's "Use the network's gateway".

## 0.1.3 (2026-11-18)

- Covee for Mac is a menu bar app. It's in the Dock and the app switcher only while one of its windows is open, and leaves them when you close the last one, staying connected in the menu bar.
- Covee for Mac has **Check for Updates…**, in the Covee menu and the menu bar. It compares the app with the newest release on GitHub and offers its disk image and release notes.

## 0.1.2 (2026-11-09)

- The console has a **Hosts** page. Once a network has its first host, admins can add, edit and remove hosts there, choosing the device from a list, and see whether each host's device is online. The first host still uses `covee host add`, which renews the certificate from the computer that manages the network. `covee update` adds the page to a network that already has hosts.
- `covee host list` and `covee status` show the list on the server, since the console can change it too.
- A host whose device was removed or replaced no longer stops you from changing other hosts. It's kept as it was, with a warning, and it still never moves to another device by itself.

## 0.1.1 (2026-11-08)

- Covee for Mac and iPhone sign in through the browser while the VPN stays on. A network that asks for a sign-in no longer keeps its own sign-in page from loading, and the connection comes up once the sign-in finishes.
- Covee for Mac has one window. **Open Covee** brings it forward instead of opening another, and Settings opens as a page in that window. Closing it leaves Covee in the menu bar.
- Covee for Mac and iPhone list your networks on the Network page, with the one in use marked. Choose another to switch, even while connected. **Add network**, also in the Mac's menu bar, checks the address, device name and key before leaving the current network. Device names are set per network; the coordinator fields left Settings.
- Hosts: give a service on any device its own address for devices in the network. `covee host add <network> grafana --to mac-mini:8080/some/sub/service` makes it open at `https://grafana.<mesh domain>`, with a valid certificate. Nothing new is reachable from the internet. See [Give your services their own addresses](docs/guide/hosts.md).
- Restoring a backup of a network with a gateway or an in-network console works. It stopped with "Archive is missing runtime image references".
- People appear by email and name. Sign-ins pass the person's email address and name from Microsoft, Google, Apple or a Covee account to the server, so the admin console and device lists show them instead of an account ID. Access still depends only on the account, never on the address. People who signed in before see the change after their next sign-in.
- Updates and other server changes finish even when the connection to the server drops, as it does when you reach the server through the network's own gateway and the change restarts it. The command keeps running on the server, and the CLI connects again and carries on from where it left off.
- The guide tells Windows users to turn on Tailscale's **Run unattended**, since Tailscale on Windows otherwise disconnects when you exit it from the taskbar.
- Covee for Mac and iPhone stay connected. If the connection stops for any reason other than **Disconnect**, such as the system ending Covee's network extension or a network change, the system starts it again by itself. A passing problem, such as the coordinator out of reach for a moment or network settings applied late, no longer ends a working connection. On iPhone, the engine keeps its memory well below the limit the system sets for VPN apps.
- Settings shows the recent connection history: when each connection started, and why it ended.
- On iPhone, Covee no longer runs out of memory when a gateway's private DNS can't be answered. The system ends a VPN app's network extension at 50 MB, and each lookup waiting on an unreachable DNS server held memory, so a phone's apps could push it over within seconds. Lookups waiting at once are now capped, and a network with a gateway tells iPhone and Android devices to send that DNS through the network, as Macs already do (Tailscale's `user-dial-routes`), so it is answered. The connection history notes memory use over 40 MB.
- Terminal and screen sharing in Covee for Mac and iPhone. Choose a device under **Devices** to open a terminal on it or share its screen.
  - The terminal signs in over SSH: with your network identity on servers running Tailscale SSH, otherwise with a key Covee makes and keeps in the Secure Enclave, or once with a password, after which Covee offers to install its key.
  - Covee confirms each device's SSH identity the first time and refuses to connect if it changes.
  - On a Mac, Share screen opens macOS Screen Sharing; on iPhone and iPad the screen opens in Covee, with touch, zoom, scrolling and a keyboard with modifier keys.
  - The console's Access policy page has the rule for signing in to servers without keys.
  - Settings lists the open-source software Covee includes, with its licenses.
- Covee for Mac and iPhone remember your networks. The Network page lists each network the device has connected to or has a saved sign-in for, so moving between them takes one tap instead of typing an address.
- The warning that the network status is unavailable no longer appears after one slow answer, and it goes away once the answers are back.
- Signing in to the admin console works in Safari, including on iPhone and iPad, where it showed "Request origin is not allowed".

## 0.1.0 (2026-10-20)

The first public release.

- `covee setup` builds a complete network on an Ubuntu 24.04 server: an existing one over SSH, or a new VM on a Proxmox host. DNS in Route 53 or Cloudflare is managed automatically; other DNS hosts are guided. Sign-in with Microsoft Entra ID, Google, Apple or Covee accounts (passkey, or password with an authenticator app). A Let's Encrypt certificate. Keys and secrets in AWS Parameter Store or only on your computer.
- Running networks: `status`, `console` (admin console through an SSH tunnel, or inside the network), `update`, `backup` and restore, `cert renew`, `rename`, `dns auto` for changing home addresses, people and sign-in methods, device keys.
- The gateway: `covee gateway` and the admin console's Gateway page carry chosen traffic (address ranges or host names, for everyone or chosen people) to private networks the server reaches, with private DNS.
- Covee for Mac (Apple silicon, macOS 15): connect, sign in, exit nodes, and the gateway switch, from the window or the menu bar. Distributed as a signed, notarized disk image.
- Covee for iPhone in TestFlight.
