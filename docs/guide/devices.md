# Connect your devices

Every device needs the network's address, such as `https://covee.example.com`, and someone allowed to sign in: a person in the Microsoft group, an approved Google or Apple account, or an invited Covee account. Servers and other machines without a person can join with a device key instead.

## Mac

1. Download [Covee.dmg](https://github.com/covee-io/covee/releases/latest/download/Covee.dmg) from the latest release, open it and drag Covee to Applications. Or: `brew install --cask covee-io/tap/covee`.
2. Open Covee. On the **Network** page, enter the network's address under **Coordinator** and click **Connect**.
3. The first time, macOS asks you to allow Covee's network extension, in System Settings → General → Login Items & Extensions → Network Extensions, and to add a VPN configuration. Allow both.
4. Covee shows **Complete sign in**. Click **Open coordinator sign in**, sign in on the network's page in your browser, and return to Covee: the Mac is connected.

Covee remembers each network it connects to, and can be connected to several at the same time. Under **Your networks** on the Network page, click **Connect** beside a network to connect to it as well, and **Leave** to leave it while the others stay connected; the menu bar has the same under **Networks**. To join a new one, click **Add network**, on the Network page or in the menu bar. A network you have used before needs no new sign-in. Control-click a network you are not connected to, to change this device's name on it or to forget it.

While a Mac is connected to several networks (up to eight):

- **Devices** lists each network's devices under the network's name, and every device's name works as always.
- The Mac uses one exit node, chosen among those of all its networks. Choosing one ends the use of another network's.
- When two networks lead to the same private range, through their gateways or a shared local network, the network connected first is used for it.
- Two networks can use the same address for different devices; networks set up before `covee setup` gave each network its own address range do. Covee then reaches the device of the network connected later at another address, shown under **Devices**. Use the device's name and the address never matters.

Covee also lives in the menu bar. From there you can disconnect, see the other devices and copy their addresses, choose an exit node, and turn the network gateway's routes on or off (**Use the network's gateway**). Covee is in the Dock only while one of its windows is open. Closing or quitting Covee leaves the Mac connected, and if the connection stops for any other reason, it starts again by itself; choose **Disconnect** to leave the network. Requires macOS 15 or later on Apple silicon.

To see whether a newer Covee is out, choose **Check for Updates…** in the Covee menu or the menu bar. It offers the new disk image and its release notes; if you installed Covee with Homebrew, run `brew upgrade --cask covee` instead.

## iPhone

The Covee iPhone app is in testing (TestFlight) and not yet in the App Store. Meanwhile, use Tailscale's iPhone app, which works with your own server:

1. Install [Tailscale](https://apps.apple.com/app/tailscale/id1470499037) from the App Store, and don't sign in yet.
2. In the iPhone's **Settings** app, scroll to the apps, open **Tailscale**, and enter your network's address under **Alternate Coordination Server URL**. If the phone was signed in to Tailscale before, also turn on **Reset Keychain**.
3. Close Tailscale from the app switcher, open it again and choose the regular sign-in (not single sign-on). Your network's sign-in page opens.

## Linux

Install the standard [Tailscale client](https://tailscale.com/download/linux), then:

```sh
sudo tailscale up --login-server=https://covee.example.com
```

It prints a link; open it on any device and sign in. To use what the network's gateway offers, add `--accept-routes`.

## Windows, Android and others

Tailscale's own apps also work with your own server. On Windows, install Tailscale and run `tailscale login --login-server=https://covee.example.com` in a terminal. Tailscale on Windows disconnects when you exit it from the taskbar or sign out of Windows; to stay connected, right-click its icon in the taskbar and turn on **Preferences → Run unattended** (or run `tailscale set --unattended=true`). On Android, open the app's account menu before signing in, choose **Use an alternate server** and enter your network's address. These platforms have not been tested with Covee yet.

## Terminal and screen sharing

Covee for Mac and iPhone can open a terminal on another device in the network, or show its screen. Choose a device under **Devices**; on a Mac, the menu bar's **Devices** menu offers the same.

- **Open terminal** signs in over SSH. A server that runs Tailscale with SSH turned on lets you in with your network identity, with no key or password (see below). Otherwise Covee signs in with its own SSH key, which it makes on your device and keeps in the Secure Enclave where there is one. The first time, a device may not know that key yet: sign in with the password once, and Covee offers to install its key. **Settings → Copy Covee's SSH key** gives the key, to add to `~/.ssh/authorized_keys` yourself.
- The first connection to a device shows its SSH identity to confirm. Covee remembers it and refuses to connect if it ever changes, in case another computer is posing as the device. A device that was reinstalled has a new identity; choose **Forget the old identity** to accept it.
- **Share screen** opens macOS Screen Sharing on a Mac. On iPhone and iPad the screen opens in Covee:
  - On a phone in portrait, the desktop opens magnified. Tap **Fit** to see the entire desktop or **Fill** for a closer look. Drag the divider to resize the trackpad. Pinch to zoom and pan with three fingers.
  - Wide views start with a small bar below the desktop. Swipe up on the bar to type. Swipe down on the shortcuts to hide the keys. The sliders button expands the controls. Choose **… → Disconnect** to end a session.
  - Slide to aim. Tap to click, tap with two fingers to right-click, or hold and move to drag. Two fingers scroll horizontally or vertically, even when zoomed in. The **…** menu includes pointer speed and a switch for using the whole screen as a trackpad when the pad is hidden.
  - On a Mac, the Dock button moves the pointer to the bottom center and brings that edge into view. This assumes the Dock is at the bottom.
  - Swipe across the shortcut strip for more keys. Tap modifiers before the key you want. Choose **… → System keyboard** for the iOS keyboard. Copy and paste use the remote computer’s clipboard.
  - Under **… → Picture**, choose **Balanced** for everyday use, **Sharp text** for small type, or **Data saver** to request stronger JPEG compression from servers that support it. Sharp text can use more bandwidth. Changes apply to the current connection.
  - **Match remote display to view** appears in **Picture** when a single-screen host advertises desktop resizing. This requests a real resolution change, which can move windows for other users. Choose **Restore original display size** before disconnecting if needed. Other hosts can still use Fit and Fill.
  - **Show session stats** displays the resolution, latest picture encoding, renderer and redraws per second. A still desktop can show zero. Balanced offers Open H.264 alongside the usual VNC formats. The remote server chooses which to send.
  - For biometric sign-in on supported devices, enable **Remember the password on this device** and **Require Face ID or Touch ID**. For an older saved password, choose **… → Forget saved password** and reconnect to set this up. Biometrics authorize the saved screen sharing credential. If macOS shows a separate lock screen, sign in there as usual.
- The other device must allow it. On a Mac, turn on **Remote Login** for the terminal and **Screen Sharing** for its screen, in System Settings → General → Sharing. On Linux, an SSH server, or Tailscale SSH.
- An iPhone or iPad can't be reached this way, since iOS has no SSH or screen sharing server.
- A device's page shows **Connection** once there is traffic to it: **Direct** when your device and that one found a route to each other, or **Through the network's relay** when they didn't and everything between them goes through the network's server. A relayed device is also marked **Relayed** in the list. The relay works, but it is slower, and a terminal or a shared screen can stall and drop. A few seconds of it when a connection starts are normal. If every device away from yours stays relayed, the network's server probably doesn't answer on UDP 3478: its administrator can check with `covee status`.

### Paired Mac stream (0.1.6 or later)

Both apps need the new streaming feature. If **Connect to Mac stream** is missing, use **Share screen** above.

1. Connect both devices to the same Covee network. On the Mac open **Network** and find **Share this Mac** under the intended network. The stream uses that network’s IPv4 address and TCP port 5901.
2. Leave **Allow keyboard and mouse** off for viewing. Turn it on before sharing to allow control. Grant Screen Recording permission and, for control, Accessibility permission. Keep the Network page open.
3. Choose **Share this Mac**. Treat the one-time code like a password. Anyone who can reach the Mac and has the code can use the invitation for the selected level of access.
4. Within two minutes, open **Devices → your Mac → Connect to Mac stream** on the iPhone or iPad. Enter the code. If a connection fails, create a new invitation.
5. Choose **Stop sharing** on the Mac to end access. The Mac also stops sharing when you leave the page.

The stream shows the main display using H.264. Fit and Fill change the view locally. To change the Mac’s resolution, enable **Allow temporary display resolution changes** with keyboard and mouse control before sharing. This can move windows. On the viewer choose **… → Picture → Match remote display to view** and match once or keep matching when the view width changes. Rotation and window resizing can trigger a new match. Simply showing the keyboard does not change the width.

Covee chooses a supported display mode, so the aspect ratio may differ from the viewer’s. Mirrored displays are excluded. **Stop matching view width** keeps the current size. **Restore original display size** returns to the initial mode. When sharing ends, Covee tries to restore the original resolution unless someone has since changed it on the Mac. If restoration fails, use System Settings → Displays.

The stream does not relocate the Dock or unlock macOS. Keyboard shortcuts assume a US layout. macOS Screen Sharing can remain off for this mode.

**Signing in to servers without keys.** On a Linux server that runs Tailscale, turn on Tailscale SSH:

```sh
sudo tailscale set --ssh
```

Then allow it in the policy's `ssh` list. The console's **Access** page has this rule ready to copy, under **Policy text**; it lets everyone sign in as any user but root to servers tagged `tag:server`:

```json
{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:server"], "users": ["autogroup:nonroot"]}
```

## Servers and machines without a person

In the admin console, open **Devices → Add a device** and choose **A server or other machine**. The console makes a one-time key owned by a tag (such as `tag:server`) and shows the commands to run on the machine; it can also let everyone in the network reach the new machine. From your computer, `covee device token <network> --tag server` makes the same kind of key and prints the command to run; then allow the tag on the console's **Access** page.

A tagged machine stays connected until you remove it. Devices of people sign in again when the network's device period ends (30 days).

## Let devices reach each other

A new network allows no traffic between devices: each device reaches the network's own services, such as the console, but no other device, until an administrator allows it on the console's **Access** page. The console's **Home** page says so while it is the case.

**Access** lists the network's rules in plain words, and has a switch for each common choice:

- **Everyone's devices can reach each other**: every person's devices reach everyone else's, on every port.
- **People can reach their own devices**: each person reaches the devices they signed in themselves, and nobody else's.
- **Everyone can reach servers**: one switch for each tag your machines joined with.
- **Everyone can use exit nodes**: people may send their internet traffic through an exit node you approved.

**Add a rule** makes a rule of your own: who it is for (everyone, chosen people, or devices with a tag), what they reach (everyone's devices, their own, devices with a tag, an address or a range of addresses, or the internet through an exit node), and on which ports. A change takes effect at once. The coordinator checks it first, and a rule it does not accept is not saved.

The rules are the `grants` list of the network's policy. **Policy text**, on the same page, shows the whole policy, for what a rule on the page can't say, such as the `ssh` list. As text, the first switch above is this rule:

```json
{"src": ["autogroup:member"], "dst": ["autogroup:member"], "ip": ["*"]}
```

Rules use [Tailscale's policy syntax](https://tailscale.com/kb/1324/grants), as Headscale implements it, and the console checks a policy before saving it. The rules Covee keeps for the network's own devices and for the gateway are marked on the page, and change where they come from, not there.

## Exit nodes and shared local networks

A device can offer itself as an **exit node**, so others send their internet traffic through it, or share a **local network** behind it (such as a home or office network). An administrator approves this in the console, and can let everyone use it: **Home** and **Devices** say when a device waits for approval, and **Review** opens it.

Next: [reach private networks through the gateway](gateway.md).
