# zyxel-secuextender-linux

[![Release](https://img.shields.io/github/v/release/rainpwn/zyxel-secuextender-linux)](https://github.com/rainpwn/zyxel-secuextender-linux/releases/latest)

[![Buy me a coffee](https://img.shields.io/badge/buy_me_a_coffee-1a1d21?style=for-the-badge&labelColor=08090a&logo=buymeacoffee&logoColor=9FEF00)](https://buymeacoffee.com/rainpwn)

An SSL VPN client for Zyxel firewalls (USG FLEX, ATP and VPN series running ZLD) that runs on Linux. It speaks the same protocol as Zyxel SecuExtender. `zyxel_sslvpn.py` is a single Python file with no dependencies outside the standard library; `secuextender_gui.py` adds a graphical interface on top of it.

Write-up: [Zyxel ZON and SecuExtender, now on Linux](https://rainpwn.blog/blog/zyxel-tools-on-linux/)

See [Tested devices](#tested-devices) for the firewalls it has been tried on and [Status](#status) for the features, and [report your firewall](https://github.com/rainpwn/zyxel-secuextender-linux/issues/new?template=device-report.yml) if it is not listed.

## Usage

```
$ sudo ./zyxel_sslvpn.py vpn.example.com 443 alice --pin 00
Unexpected certificate, sha256=3f1c...e9
(if this is your firewall, run again with --pin 3f1c...e9)

$ sudo ./zyxel_sslvpn.py vpn.example.com 443 alice --pin 3f1c...e9
Password:
login ok
tunnel: ip 10.99.0.2 peer 10.99.0.1 dns ['10.99.0.53'] routes [('192.168.10.0', '255.255.255.0')]
+ ip link set zyvpn0 mtu 1370 up
+ ip addr add 10.99.0.2 peer 10.99.0.1 dev zyvpn0
+ ip route add 192.168.10.0/255.255.255.0 dev zyvpn0
+ resolvectl dns zyvpn0 10.99.0.53
connected on zyvpn0, Ctrl+C to disconnect
```

Zyxel firewalls use self-signed certificates, so the client checks the certificate's SHA-256 fingerprint. Run it once with any value to print the fingerprint, check it, then pass it with `--pin`.

The client:

- logs in and creates a `tun` interface with the address, routes and DNS servers the firewall pushes,
- warns when a pushed route overlaps a network this computer already reaches, such as a home LAN or a Docker bridge with the same addresses, and says which of the two the shared addresses will use,
- logs out when you press Ctrl+C or when it receives SIGTERM (so it works under systemd),
- removes the interface, its routes and its DNS settings when it exits.

| Option | Meaning |
|---|---|
| `--pin SHA256` | Expected certificate fingerprint |
| `--insecure` | Do not check the certificate |
| `--dev NAME` | Name of the tun interface (default `zyvpn0`) |
| `--no-dns` | Ignore the DNS servers pushed by the firewall |
| `--mtu N` | MTU of the tun interface (default 1370) |
| `--reconnect` | Log in again when the tunnel drops, waiting 5 to 60 seconds between attempts |
| `--password-stdin` | Read the password from the first line of stdin, disconnect when stdin is closed |
| `--two-factor` | Once connected, read the two-factor code from stdin and send it to the firewall |
| `--two-factor-port N` | Port of the firewall's authorization page (default 8008) |
| `--stats N` | Print packets, bytes, speed and latency every N seconds |
| `-v` | Print the configuration XML and the first packet received |

The password is read from the terminal, or from `ZYXEL_VPN_PASSWORD` for scripts.

With `--reconnect` the client retries after network errors and after the firewall closes the tunnel. It stops if the first connection fails, if the firewall refuses the login or if the certificate changes. A tunnel whose network went away is detected within about 90 seconds.

With `--stats 5` the client prints a line like this every 5 seconds:

```
stats: up 0:14:32, sent 18342 packets 2.9 MB 4.1 kB/s, received 24107 packets 21.6 MB 38.2 kB/s, latency 23 ms, 2 retransmissions
```

Packets and bytes are what went through the tunnel since it came up, and the speed is the average since the previous line. Latency is the round trip time to the firewall that the kernel measures on the tunnel's TCP connection, and retransmissions counts the TCP segments it had to send again. When the tunnel ends the client prints the same counters once more, starting with `total:`.

If your account has two-factor authentication for VPN access, add `--two-factor`. The firewall lets nothing through the tunnel until it receives your code, so the client asks for it as soon as the tunnel is up: type the code from your authenticator app, or the one the firewall sent you, and press Enter. A refused code can be typed again. With `--reconnect` the client asks for a new code after every reconnection. The authorization page must be reachable from the internet, on the port set under Two-factor Authentication on the firewall.

## Graphical interface

```
$ ./secuextender_gui.py
```

`secuextender_gui.py` is a Tk window around the client. Run it as your normal user, keeping it next to `zyxel_sslvpn.py`; it starts the client as root through `pkexec`. The first time you connect to a server it shows the certificate fingerprint and asks you to confirm it. The fingerprint is saved, and the window asks again, with a warning, only if the server presents a different certificate. Once connected you can minimize the window; it comes back if the tunnel drops.

![Connected, with the statistics below the form](screenshots/main.png)

<p>
  <img src="screenshots/certificate.png" alt="Certificate fingerprint confirmation" width="49%">
  <img src="screenshots/about.png" alt="About dialog with version and update check" width="49%">
</p>

Servers that connect successfully are saved, with the username, in `~/SecuExtender.xml`:

```xml
<?xml version="1.0" standalone="yes"?>
<SecuExtender>
  <server>
    <host>server.hostname:1443</host>
    <user>kevin</user>
    <pin>3f1c...e9</pin>
  </server>
</SecuExtender>
```

To remember the password, check **Remember password in the keyring** under the password field (it needs `secret-tool`). After the connection succeeds, the password goes into your desktop keyring (GNOME Keyring or another Secret Service provider), one entry per server, port and username, and fills the field the next time you choose that server. **Forget saved password** removes it. **Show** next to the password field displays the password while you type it. A right click on a field opens a menu to cut, copy, paste and select all.

Check **Reconnect when the tunnel drops** to start the client with `--reconnect`. The choice is saved as `reconnect="yes"` on the `<SecuExtender>` element of that file.

Check **Ask for a two-factor code after connecting** to start the client with `--two-factor`: a dialog asks for the code once the tunnel is up, and again after a reconnection. The window uses port 8008 for the authorization page. The choice is saved as `twofactor="yes"` in the same file.

While connected, the window shows how long the tunnel has been up, the packets and bytes sent and received with the current speed, and the latency to the firewall, updated every 2 seconds.

**Show details** opens the client output under the form. It opens by itself when a connection fails or drops.

Check **Show a tray icon and minimize to it** to put an icon in the system tray. While it is checked, minimizing the window removes it from the taskbar; **Show window** in the icon's menu, or a middle click on the icon, brings it back. The menu also shows the connection status and has **Connect** and **Disconnect**. A dot on the icon has the colour of the status: grey when not connected, blue while connecting, green when connected and red after an error. The box appears when the AppIndicator library is installed (see Requirements). GNOME has no system tray of its own: there the icon needs the AppIndicator extension (`gnome-shell-extension-appindicator` on Debian, already enabled on Ubuntu), and without it the window minimizes as usual. The choice is saved as `tray="yes"` in the same file.

The window opens at the width it had when you last closed it, and the details open at the height they had, saved as `size` in the same file. It is never taller than the screen. Where the tray library is installed and the desktop runs on X11, it opens in the middle of the monitor the pointer is on.

## Tested devices

| Device | Result |
|---|---|
| ATP100 | Works |
| ATP200 | Works |
| ATP700 | Works |
| USG40 | Works |
| USG60 | Works, reported with firmware V4.73 ([#2](https://github.com/rainpwn/zyxel-secuextender-linux/issues/2)) |

## Status

| Feature | Status |
|---|---|
| Login, tunnel and traffic | Tested on the firewalls in [Tested devices](#tested-devices) |
| Reconnecting with `--reconnect` | Tested after a network outage |
| Routes and DNS pushed by the firewall | Applied as received; depends on the firewall's SSL VPN settings |
| IPv6 inside the tunnel | Not supported: the firewall pushes IPv4 settings only |
| Two-factor authentication with `--two-factor` | Tested on an ATP700 with Google Authenticator |
| Client certificates | Not implemented |
| `secuextender_gui.py` | Tested on Linux |
| Remembering passwords in the GUI | Tested on Ubuntu 24.04 with GNOME Keyring |
| Tray icon in the GUI | Reported working on Linux Mint 27 with Cinnamon ([#4](https://github.com/rainpwn/zyxel-secuextender-linux/issues/4)) |

If it works or fails on another model, please [open an issue](https://github.com/rainpwn/zyxel-secuextender-linux/issues/new?template=device-report.yml) with the model, the firmware version and the output of `-v` with addresses redacted.

## Requirements

- Linux with Python 3.8 or later and the `tun` module
- Root, to create the interface and the routes
- `iproute2`, and `resolvectl` (systemd-resolved) if you want the pushed DNS servers applied
- For the GUI: Tk for Python (`python3-tk` on Debian and Ubuntu) and `pkexec` (polkit)
- To remember passwords in the GUI (optional): `secret-tool` (`libsecret-tools` on Debian and Ubuntu, `libsecret` on Fedora) and a keyring such as GNOME Keyring
- For the tray icon in the GUI (optional): PyGObject and the Ayatana AppIndicator library (`python3-gi` and `gir1.2-ayatanaappindicator3-0.1` on Debian and Ubuntu)

## Install

### Debian and Ubuntu

Download the `.deb` from the [latest release](https://github.com/rainpwn/zyxel-secuextender-linux/releases/latest) and install it with apt or with your desktop's package installer:

```
sudo apt install ./zyxel-secuextender-linux_*_all.deb
```

It adds the `zyxel-sslvpn` and `secuextender-gui` commands and a SecuExtender for Linux entry in the applications menu. **About** shows the command that removes the package, with a **Copy** button. To build the package from a clone, run `./build-deb.sh` (it needs `dpkg-deb`).

### Other distributions

```
curl -O https://raw.githubusercontent.com/rainpwn/zyxel-secuextender-linux/main/zyxel_sslvpn.py
chmod +x zyxel_sslvpn.py
sudo ./zyxel_sslvpn.py vpn.example.com 443 alice --pin 00
```

For the graphical interface, download `secuextender_gui.py` next to it as well:

```
curl -O https://raw.githubusercontent.com/rainpwn/zyxel-secuextender-linux/main/secuextender_gui.py
chmod +x secuextender_gui.py
./secuextender_gui.py
```

## How it works

[PROTOCOL.md](PROTOCOL.md) documents the protocol: login, tunnel setup, the configuration the firewall pushes, packet framing and logout.

## Legal

This project is not affiliated with Zyxel. Zyxel and SecuExtender are trademarks of their respective owners.

The protocol was recovered by decompiling SecuExtender for interoperability with Linux, which Article 6 of EU Directive 2009/24/EC allows when the information is not otherwise available.

## Support

If this tool saved you some time, you can [buy me a coffee](https://buymeacoffee.com/rainpwn).

## Contributors

Massimiliano Bernini reported bugs, tested on Linux Mint and proposed the saved fingerprint, the **Show** link, the field menu, Enter on the number pad, **Connect** and **Disconnect** in the tray menu, the status colour on the tray icon and the uninstall command in **About**.

## License

MIT. See [LICENSE](LICENSE).

Alessandro Sgreccia
