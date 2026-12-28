#!/usr/bin/env python3
"""zyxel_sslvpn.py - SSL VPN client for Zyxel ZLD firewalls (USG FLEX, ATP, VPN series),
speaking the same protocol as Zyxel SecuExtender 4.x.

  sudo ./zyxel_sslvpn.py vpn.example.com 443 user --pin <certificate sha256>

The protocol is documented in PROTOCOL.md.
"""
import argparse, getpass, hashlib, ipaddress, json, os, re, select, shutil, signal, socket, ssl, struct, subprocess
import sys, threading, time, fcntl
from urllib.parse import quote

__version__ = "0.5.0"

PROXY_PORT = 10444      # hard-coded in SecuExtender (SetConnCTX)
ASK_CODE = "two-factor code required: type it and press Enter"  # the GUI looks for the part before the colon
MTU = 1370              # MTU of the SecuExtender TAP adapter
IFF_TUN, IFF_NO_PI, TUNSETIFF = 0x0001, 0x1000, 0x400454CA


def tls_connect(a, port=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # firewalls ship self-signed certificates: checked against --pin below
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # same as the Windows client
    s = ctx.wrap_socket(socket.create_connection((a.host, port or a.port), timeout=30), server_hostname=a.host)
    fp = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
    if not a.insecure and fp != a.pin.replace(":", "").lower():
        sys.exit(f"Unexpected certificate, sha256={fp}\n(if this is your firewall, run again with --pin {fp})")
    return s


def recv_until(s, marker, limit=65536):
    buf = b""
    while marker not in buf:
        d = s.recv(4096)
        if not d or len(buf) > limit:
            raise ConnectionError(f"connection closed before {marker!r}: {buf[:300]!r}")
        buf += d
    return buf


def login(a, password):
    body = f"username={quote(a.user, safe='')}&pwd={quote(password, safe='')}&password={quote(password, safe='')}&loginTosslvpn=true"
    hp = f"{a.host}:{a.port}"
    req = (f"POST / HTTP/1.1\r\nHost: {hp}\r\nReferer: https://{hp}\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\nConnection: Keep-Alive\r\n"
           f"Content-Length: {len(body)}\r\n\r\n{body}")
    with tls_connect(a) as s:
        s.sendall(req.encode())
        resp = recv_until(s, b"\r\n\r\n").decode("latin1")
    m = re.search(r"Set-Cookie: authtok=([^;\r\n]*);", resp, re.I)
    if not m and re.match(r"HTTP/\S+ 5", resp):  # the firewall is starting up: not a refused password
        raise ConnectionError("login not available: " + resp.split("\r\n")[0])
    if not m:
        sys.exit("Login failed, no authtok cookie. Response headers:\n" + resp.split("\r\n\r\n")[0])
    return m.group(1)


def logout(a, tok):
    hp = f"{a.host}:{a.port}"
    body = "perform=logout"
    req = (f"POST /setuser.cgi HTTP/1.1\r\nHost: {hp}\r\nReferer: https://{hp}\r\nCookie: authtok={tok};\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\nConnection: Keep-Alive\r\n"
           f"Content-Length: {len(body)}\r\n\r\n{body}")
    with tls_connect(a) as s:
        s.sendall(req.encode())


def authorize(a, code):
    """Two-factor authentication: the firewall drops what the tunnel carries until this page accepts the code."""
    hp = f"{a.host}:{a.two_factor_port}"
    body = f"key={quote(code, safe='')}&mobile=1&typ=0"
    req = (f"POST /2FA-access.cgi HTTP/1.1\r\nHost: {hp}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
           f"Connection: close\r\nContent-Length: {len(body)}\r\n\r\n{body}")
    with tls_connect(a, a.two_factor_port) as s:
        s.sendall(req.encode())
        return authorized(recv_until(s, b"</html>").decode("latin1"))


def authorized(page):
    return 'mySate = "1"' in page  # the page's own spelling; "2" is a refused or expired code


def read_stdin(a):
    """After the password, each line of stdin is a two-factor code. With --password-stdin the end of stdin
    disconnects: the GUI runs us as root through pkexec and cannot signal us, so it closes stdin instead."""
    for line in sys.stdin:
        if a.two_factor and line.strip():
            try:
                ok = authorize(a, line.strip())
            except (OSError, SystemExit) as e:  # SystemExit: the certificate on that port is not the pinned one
                ok = False
                print("two-factor code not sent:", e, file=sys.stderr)
            print("two-factor code accepted" if ok else f"two-factor code refused\n{ASK_CODE}", file=sys.stderr)
    if a.password_stdin:
        os.kill(os.getpid(), signal.SIGTERM)


def negotiate(a, tok):
    s = tls_connect(a)
    s.sendall((f"CONNECT 127.0.0.1:{PROXY_PORT} HTTP/1.1\r\nUser-Agent: WinInet\r\nHost: {a.host}:{a.port}\r\n"
               f"Content-Length: 0\r\nConnection: Keep-Alive\r\nCache-Control: no-cache\r\n"
               f"Cookie: authtok={tok}\r\n\r\n").encode())
    head, _, rest = recv_until(s, b"\r\n\r\n").partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.0 200 Connection Established"):
        hint = " (the firewall's SSL VPN daemon is down; Zyxel's client suggests a reboot)" if b"502" in head else ""
        raise ConnectionError(f"CONNECT refused{hint}: {head[:200]!r}")
    s.sendall(f"GET /NetExtInit {tok}".encode())
    buf = rest
    while b"</configuration>" not in buf:
        d = s.recv(4096)
        if not d:
            raise ConnectionError(f"incomplete configuration: {buf[:300]!r}")
        buf += d
    xml, _, extra = buf.partition(b"</configuration>")
    xml = xml.decode("latin1") + "</configuration>"
    if a.verbose:
        print(xml, file=sys.stderr)
    s.sendall(f"GET /NetExtDone {tok}".encode())
    return s, parse_config(xml), extra


def parse_config(xml):
    tag = lambda name, text: re.findall(rf"<{name}>\s*([^<]*?)\s*</{name}>", text, re.I)
    node = re.search(r"<node>(.*?)</node>", xml, re.I | re.S)
    if not node:
        sys.exit("XML without <node>:\n" + xml)
    n = node.group(1)
    areas = [(tag("ip", x)[0], tag("mask", x)[0]) for x in re.findall(r"<area>(.*?)</area>", xml, re.I | re.S)
             if tag("ip", x) and tag("mask", x)]
    return {"ip": tag("ip", n)[0], "mask": (tag("mask", n) or ["255.255.255.255"])[0],
            "peer": tag("localip", n)[0], "dns": tag("dns", xml)[:8], "areas": areas[:8]}


def sh(*cmd, check=True):
    print("+", " ".join(cmd), file=sys.stderr)
    return subprocess.run(cmd, check=check)


def ip_json(*args):
    r = subprocess.run(("ip", "-j") + args, capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


def overlaps(areas, routes, dev):
    """Warnings for the pushed routes that overlap a route of another interface (routes: `ip -j -4 route show`)."""
    out = []
    for net, mask in areas:
        for r in routes:
            try:
                a = ipaddress.ip_network(f"{net}/{mask}", strict=False)
                b = ipaddress.ip_network(r.get("dst", ""), strict=False)
            except ValueError:  # "default", or an area the firewall got wrong
                continue
            if r.get("dev") in (None, dev) or not a.prefixlen or not a.overlaps(b):
                continue
            # the longer prefix wins; on a tie ours is added only if the other one has a metric
            ours = a.prefixlen > b.prefixlen or a.prefixlen == b.prefixlen and r.get("metric", 0) > 0
            out.append(f"warning: route {a} from the firewall overlaps {b} on {r['dev']}: "
                       f"the addresses they share go through {'the tunnel' if ours else r['dev']}")
    return out


def setup_tun(name, cfg, no_dns, mtu, firewall):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI))
    name = ifr[:16].rstrip(b"\0").decode()
    sh("ip", "link", "set", name, "mtu", str(mtu), "up")
    sh("ip", "addr", "add", cfg["ip"], "peer", cfg["peer"], "dev", name)
    for w in overlaps(cfg["areas"], ip_json("-4", "route", "show"), name):
        print(w, file=sys.stderr)
    for net, mask in cfg["areas"]:  # add, not replace: replace would delete the route of a local network for good
        sh("ip", "route", "add", f"{net}/{mask}", "dev", name, check=False)
    if (ip_json("route", "get", firewall) or [{}])[0].get("dev") == name:
        print(f"warning: the firewall address {firewall} is inside a pushed route: "
              "the tunnel would carry its own connection", file=sys.stderr)
    if cfg["dns"] and not no_dns:
        if shutil.which("resolvectl"):
            sh("resolvectl", "dns", name, *cfg["dns"], check=False)
        else:
            print("resolvectl not found, DNS servers not set:", cfg["dns"], file=sys.stderr)
    return fd, name  # non-persistent tun: closing fd removes the interface, its routes and DNS


def keepalive(s):
    """The protocol has no keepalive: let TCP notice within 90 s that the network went away."""
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt, v in ((socket.TCP_KEEPIDLE, 30), (socket.TCP_KEEPINTVL, 10), (socket.TCP_KEEPCNT, 6),
                   (socket.TCP_USER_TIMEOUT, 90000)):
        s.setsockopt(socket.IPPROTO_TCP, opt, v)


def size(n):
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000


def tcp_info(s):
    """(round trip time in microseconds, segments retransmitted) of the connection to the firewall, from the kernel."""
    try:
        info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        return struct.unpack_from("I", info, 68)[0], struct.unpack_from("I", info, 100)[0]  # tcpi_rtt, tcpi_total_retrans
    except (OSError, struct.error):
        return 0, 0


def stats_line(up, c, rate, rtt, retrans):
    """c: packets and bytes sent, packets and bytes received. rate: bytes per second each way, or None."""
    m, sec = divmod(int(up), 60)
    sent, received = (f"{c[i]} packets {size(c[i + 1])}" + (f" {size(rate[i // 2])}/s" if rate else "") for i in (0, 2))
    return (f"up {m // 60}:{m % 60:02}:{sec:02}, sent {sent}, received {received}, "
            f"latency {rtt / 1000:.0f} ms, {retrans} retransmissions")


def pump(s, fd, extra, verbose, every=0):
    """Move packets until the tunnel closes. every: seconds between two lines of statistics, 0 for none."""
    buf, first = extra, True
    c, start = [0, 0, 0, 0], time.monotonic()
    last, due = list(c), start + every
    try:
        while True:
            wait = max(due - time.monotonic(), 0) if every else None
            r = [s] if s.pending() else select.select([s, fd], [], [], wait)[0]
            if every and (now := time.monotonic()) >= due:
                rate = [(c[1] - last[1]) / every, (c[3] - last[3]) / every]
                print("stats:", stats_line(now - start, c, rate, *tcp_info(s)), file=sys.stderr)
                last, due = list(c), now + every
            if fd in r:
                pkt = os.read(fd, 65535)
                s.sendall(struct.pack(">H", len(pkt)) + pkt)
                c[0] += 1
                c[1] += len(pkt)
            if s in r:
                d = s.recv(65536)
                if not d:
                    print("tunnel closed", file=sys.stderr)
                    return
                buf += d
                while len(buf) >= 2 and len(buf) >= 2 + (n := struct.unpack(">H", buf[:2])[0]):
                    pkt, buf = buf[2:2 + n], buf[2 + n:]
                    if first:
                        first = False
                        if verbose or pkt[:1] and pkt[0] >> 4 not in (4, 6):
                            print("first packet from the firewall:", pkt[:32].hex(), file=sys.stderr)
                    os.write(fd, pkt)
                    c[2] += 1
                    c[3] += n
    finally:
        print("total:", stats_line(time.monotonic() - start, c, None, *tcp_info(s)), file=sys.stderr)


def main():
    p = argparse.ArgumentParser(description="Zyxel SSL VPN client (SecuExtender protocol)")
    p.add_argument("host"); p.add_argument("port", type=int); p.add_argument("user")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--pin", help="sha256 of the firewall certificate (hex)")
    g.add_argument("--insecure", action="store_true", help="do not check the certificate")
    p.add_argument("--dev", default="zyvpn%d", help="tun interface name")
    p.add_argument("--no-dns", action="store_true", help="ignore the DNS servers pushed by the firewall")
    p.add_argument("--mtu", type=int, default=MTU, help=f"MTU of the tun interface (default {MTU})")
    p.add_argument("--reconnect", action="store_true", help="log in again when the tunnel drops")
    p.add_argument("--password-stdin", action="store_true",
                   help="read the password from the first line of stdin; disconnect when stdin is closed")
    p.add_argument("--two-factor", action="store_true",
                   help="once connected, read the two-factor code from stdin and send it to the firewall")
    p.add_argument("--two-factor-port", type=int, default=8008, metavar="PORT",
                   help="port of the firewall's authorization page (default 8008)")
    p.add_argument("--stats", type=int, default=0, metavar="SECONDS",
                   help="print packets, bytes, speed and latency every SECONDS")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = p.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root (tun device, routes)")
    if a.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = os.environ.get("ZYXEL_VPN_PASSWORD") or getpass.getpass("Password: ")
    for sig in (signal.SIGINT, signal.SIGTERM):  # kill and systemd stop must log out too
        signal.signal(sig, signal.default_int_handler)
    if a.password_stdin or a.two_factor:
        threading.Thread(target=read_stdin, args=(a,), daemon=True).start()

    up = False  # a tunnel has been up: only from then on does --reconnect try again
    stale, delay = None, 5  # stale: a token whose logout did not reach the firewall
    try:
        while True:
            try:
                if stale:  # or the firewall may refuse the new login as a second session
                    logout(a, stale)
                    stale = None
                tok = login(a, password)
                print("login ok", file=sys.stderr)
                try:
                    s, cfg, extra = negotiate(a, tok)
                    s.settimeout(None)
                    keepalive(s)
                    print(f"tunnel: ip {cfg['ip']} peer {cfg['peer']} dns {cfg['dns']} routes {cfg['areas']}",
                          file=sys.stderr)
                    fd, name = setup_tun(a.dev, cfg, a.no_dns, a.mtu, s.getpeername()[0])
                    print(f"connected on {name}, Ctrl+C to disconnect", file=sys.stderr)
                    if a.two_factor:
                        print(ASK_CODE, file=sys.stderr)
                    up, delay = True, 5
                    try:
                        pump(s, fd, extra, a.verbose, max(a.stats, 0))
                    finally:
                        os.close(fd)
                        s.close()
                finally:
                    try:
                        logout(a, tok)
                        print("logged out", file=sys.stderr)
                    except OSError as e:
                        print("logout not sent:", e, file=sys.stderr)
                        stale = tok
            except OSError as e:
                if not (a.reconnect and up):
                    sys.exit(f"connection failed: {e}")
                print(f"connection lost: {e}", file=sys.stderr)
            if not a.reconnect:
                break
            print(f"reconnecting in {delay} s", file=sys.stderr)
            time.sleep(delay)
            delay = min(delay * 2, 60)
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
