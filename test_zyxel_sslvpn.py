#!/usr/bin/env python3
"""Checks for the parts of zyxel_sslvpn.py that need no firewall. Run it on Linux: python3 test_zyxel_sslvpn.py"""
from zyxel_sslvpn import authorized, overlaps, parse_config, size, stats_line

cfg = parse_config("<configuration><node><ip>10.99.0.2</ip><localip>10.99.0.1</localip></node><dns>10.99.0.53</dns>"
                   "<area><ip>192.168.10.0</ip><mask>255.255.255.0</mask></area></configuration>")
assert cfg == {"ip": "10.99.0.2", "mask": "255.255.255.255", "peer": "10.99.0.1", "dns": ["10.99.0.53"],
               "areas": [("192.168.10.0", "255.255.255.0")]}

routes = [{"dst": "default", "gateway": "192.168.1.1", "dev": "wlan0"},
          {"dst": "192.168.1.0/24", "dev": "wlan0"},                  # as the kernel adds it
          {"dst": "192.168.2.0/24", "dev": "eth0", "metric": 100},    # as NetworkManager adds it
          {"dst": "172.17.0.0/16", "dev": "docker0"},
          {"dst": "10.99.0.1", "dev": "zyvpn0"},
          {"dst": "10.5.0.0/16", "type": "unreachable"}]


def check(area, *expected):
    got = overlaps([area], routes, "zyvpn0")
    assert len(got) == len(expected) and all(e in g for e, g in zip(expected, got)), (area, got)


check(("192.168.10.0", "255.255.255.0"))                                # nothing in common
check(("192.168.1.0", "255.255.255.0"), "go through wlan0")             # same subnet, no metric: ours is not added
check(("192.168.2.0", "255.255.255.0"), "go through the tunnel")        # same subnet, the other has a metric
check(("172.17.5.0", "255.255.255.0"), "go through the tunnel")         # ours is more specific
check(("172.16.0.0", "255.240.0.0"), "172.17.0.0/16 on docker0: the addresses they share go through docker0")
check(("192.168.0.0", "255.255.0.0"), "wlan0", "eth0")                  # two local networks inside one route
check(("10.99.0.0", "255.255.255.0"))                                   # our own interface does not count
check(("0.0.0.0", "0.0.0.0"))                                           # full tunnel: local networks stay local
check(("10.5.0.0", "255.255.0.0"))                                      # a route without an interface
check(("bad", "255.255.255.0"))
# the firewall's answer to a two-factor code, as an ATP700 sends it
assert authorized('<script language="JavaScript">\n\tvar mySate = "1";\n\t\n\tvar errorMsg = {')
assert not authorized('<script language="JavaScript">\n\tvar mySate = "2";\n\t\n\tvar errorMsg = {')
assert not authorized('<script language="JavaScript">\n\tvar myKey = "";')  # the page that asks for the code
assert [size(n) for n in (0, 999, 1000, 1500000, 2.5e12)] == ["0 B", "999 B", "1.0 kB", "1.5 MB", "2500.0 GB"]
assert stats_line(3725, [10, 2000, 20, 3000000], [512, 20480], 23400, 2) == (
    "up 1:02:05, sent 10 packets 2.0 kB 512 B/s, received 20 packets 3.0 MB 20.5 kB/s, latency 23 ms, 2 retransmissions")
assert stats_line(5, [1, 84, 0, 0], None, 0, 0) == "up 0:00:05, sent 1 packets 84 B, received 0 packets 0 B, latency 0 ms, 0 retransmissions"
print("ok")
