from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import json
import socket

from .colour_design_system import C
from .config import CONFIG
from .flow_model import Flow

# ═══════════════════════════════════════════════════════════════
# OFFLINE GEO / ASN STUB — address classification
# ═══════════════════════════════════════════════════════════════


# (network, class, note) — IANA special-purpose + bogon ranges
_SPECIAL_V4: List[Tuple[str, str, str]] = [
    ("0.0.0.0/8",          "bogon",      "this-network (RFC 1122)"),
    ("10.0.0.0/8",         "private",    "RFC 1918"),
    ("100.64.0.0/10",      "cgnat",      "carrier-grade NAT (RFC 6598)"),
    ("127.0.0.0/8",        "loopback",   "loopback"),
    ("169.254.0.0/16",     "link-local", "APIPA / link-local"),
    ("172.16.0.0/12",      "private",    "RFC 1918"),
    ("192.0.0.0/24",       "bogon",      "IETF protocol assignments"),
    ("192.0.2.0/24",       "bogon",      "TEST-NET-1 documentation"),
    ("192.88.99.0/24",     "bogon",      "deprecated 6to4 relay anycast"),
    ("192.168.0.0/16",     "private",    "RFC 1918"),
    ("198.18.0.0/15",      "bogon",      "benchmarking (RFC 2544)"),
    ("198.51.100.0/24",    "bogon",      "TEST-NET-2 documentation"),
    ("203.0.113.0/24",     "bogon",      "TEST-NET-3 documentation"),
    ("224.0.0.0/4",        "multicast",  "multicast"),
    ("240.0.0.0/4",        "bogon",      "reserved (class E)"),
    ("255.255.255.255/32", "broadcast",  "limited broadcast"),
]

_SPECIAL_V6: List[Tuple[str, str, str]] = [
    ("::/128",        "unspecified", "unspecified"),
    ("::1/128",       "loopback",    "loopback"),
    ("::ffff:0:0/96", "mapped",      "IPv4-mapped"),
    ("64:ff9b::/96",  "nat64",       "NAT64 well-known prefix"),
    ("100::/64",      "bogon",       "discard-only (RFC 6666)"),
    ("2001:db8::/32", "bogon",       "documentation"),
    ("2001::/32",     "public",      "Teredo"),
    ("2002::/16",     "public",      "6to4"),
    ("fc00::/7",      "private",     "unique local (ULA)"),
    ("fe80::/10",     "link-local",  "link-local"),
    ("fec0::/10",     "bogon",       "deprecated site-local"),
    ("ff00::/8",      "multicast",   "multicast"),
]

_SPECIAL_NETS: List[Tuple[Any, str, str]] = []
for _cidr, _cls, _note in _SPECIAL_V4 + _SPECIAL_V6:
    _SPECIAL_NETS.append((ipaddress.ip_network(_cidr), _cls, _note))
# most specific first
_SPECIAL_NETS.sort(key=lambda t: -t[0].prefixlen)

_ADDR_CACHE: Dict[str, Tuple[str, str]] = {}

def classify_ip(addr: str) -> Tuple[str, str]:
    """Return (class, note). Classes: public, private, loopback, link-local,
    cgnat, multicast, broadcast, bogon, unspecified, invalid ..."""
    if addr in _ADDR_CACHE:
        return _ADDR_CACHE[addr]
    res: Tuple[str, str]
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        res = ("invalid", "not an IP address")
        _ADDR_CACHE[addr] = res
        return res
    if ip.version == 4 and int(ip) == 0:
        res = ("unspecified", "wildcard 0.0.0.0")
    else:
        res = ("public", "globally routable")
        for net, cls, note in _SPECIAL_NETS:
            if ip.version == net.version and ip in net:
                res = (cls, note)
                break
        if res[0] == "mapped" and isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            res = classify_ip(str(ip.ipv4_mapped))
    _ADDR_CACHE[addr] = res
    return res

def is_external(addr: str) -> bool:
    return classify_ip(addr)[0] in ("public", "bogon")

# Well-known port → service (IANA + common security-relevant ports)
_SERVICES: Dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp-server", 68: "dhcp-client", 69: "tftp", 80: "http", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc",
    137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 162: "snmp-trap", 179: "bgp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 500: "isakmp", 514: "syslog", 515: "lpd",
    520: "rip", 546: "dhcpv6-client", 547: "dhcpv6-server", 548: "afp",
    554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps", 853: "dns-over-tls",
    873: "rsync", 902: "vmware", 989: "ftps-data", 990: "ftps", 993: "imaps",
    995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql", 1521: "oracle",
    1723: "pptp", 1883: "mqtt", 1900: "ssdp", 2049: "nfs", 2375: "docker",
    2376: "docker-tls", 2379: "etcd", 3128: "squid", 3260: "iscsi", 3306: "mysql",
    3389: "rdp", 3478: "stun", 4369: "epmd", 4444: "metasploit?", 4500: "ipsec-nat",
    5000: "upnp/flask", 5060: "sip", 5222: "xmpp", 5353: "mdns", 5355: "llmnr",
    5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5938: "teamviewer",
    5985: "winrm", 5986: "winrm-tls", 6000: "x11", 6379: "redis", 6443: "k8s-api",
    6660: "irc", 6667: "irc", 6697: "ircs", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "php-fpm", 9001: "tor-orport", 9050: "tor-socks", 9090: "prometheus",
    9100: "jetdirect", 9200: "elasticsearch", 9418: "git", 10250: "kubelet",
    11211: "memcached", 27017: "mongodb", 31337: "elite?", 51820: "wireguard",
}

# Ports frequently used by reverse shells, C2 frameworks and bind shells
_SUSPICIOUS_PORTS = {1234, 1337, 4242, 4444, 4445, 5555, 6666, 6969, 7777, 8888,
                     9001, 9999, 12345, 31337, 54321}

# Interpreters / shells that should rarely hold an outbound socket themselves
_SHELL_NAMES = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash",
                "busybox"}
_INTERPRETERS = {"python", "python2", "python3", "perl", "ruby", "php", "lua",
                 "node", "nc", "ncat", "netcat", "socat", "telnet", "awk", "gawk",
                 "openssl", "tclsh", "pwsh"}

# Tools whose listening socket is a strong bind-shell indicator
_BIND_TOOLS = {"nc", "ncat", "netcat", "socat", "telnet", "openssl", "busybox"}

def service_name(port: int, proto: str = "tcp") -> str:
    if port in _SERVICES:
        return _SERVICES[port]
    try:
        return socket.getservbyport(port, "udp" if proto.startswith("udp") else "tcp")
    except (OSError, OverflowError):
        return ""

def port_class(port: int) -> str:
    if port == 0:
        return "any"
    if port < 1024:
        return "system"
    if port < 49152:
        return "registered"
    return "ephemeral"

# ── Optional local enrichment file ──────────────────────────
#   {
#     "networks": [ {"cidr": "8.8.8.0/24", "label": "Google DNS",
#                    "asn": "AS15169", "country": "US", "risk": "low"} ],
#     "hosts":    { "203.0.113.5": {"label": "lab-c2", "risk": "high"} },
#     "ports":    { "8443": "internal-api" }
#   }

class Enrichment:
    def __init__(self) -> None:
        self.networks: List[Tuple[Any, Dict[str, str]]] = []
        self.hosts: Dict[str, Dict[str, str]] = {}
        self.ports: Dict[int, str] = {}
        self.path = ""
        self.errors: List[str] = []

    @property
    def loaded(self) -> bool:
        return bool(self.networks or self.hosts or self.ports)

    def load(self, path: str) -> bool:
        self.__init__()
        p = Path(path).expanduser()
        self.path = str(p)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.errors.append(f"enrichment file not found: {p}")
            return False
        except (OSError, json.JSONDecodeError) as e:
            self.errors.append(f"enrichment file invalid: {e}")
            return False
        if not isinstance(data, dict):
            self.errors.append("enrichment root must be a JSON object")
            return False
        for item in data.get("networks", []) or []:
            if not isinstance(item, dict) or "cidr" not in item:
                continue
            try:
                net = ipaddress.ip_network(str(item["cidr"]), strict=False)
            except ValueError:
                self.errors.append(f"bad cidr {item.get('cidr')!r}")
                continue
            meta = {k: str(v) for k, v in item.items() if k != "cidr"}
            self.networks.append((net, meta))
        self.networks.sort(key=lambda t: -t[0].prefixlen)
        hosts = data.get("hosts", {}) or {}
        if isinstance(hosts, dict):
            for h, meta in hosts.items():
                if isinstance(meta, dict):
                    self.hosts[str(h)] = {k: str(v) for k, v in meta.items()}
                else:
                    self.hosts[str(h)] = {"label": str(meta)}
        ports = data.get("ports", {}) or {}
        if isinstance(ports, dict):
            for k, v in ports.items():
                try:
                    self.ports[int(k)] = str(v)
                except ValueError:
                    continue
        return True

    def lookup(self, addr: str) -> Dict[str, str]:
        if addr in self.hosts:
            return dict(self.hosts[addr])
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return {}
        for net, meta in self.networks:
            if ip.version == net.version and ip in net:
                out = dict(meta)
                out.setdefault("cidr", str(net))
                return out
        return {}

ENRICH = Enrichment()

def init_enrichment(path: Optional[str] = None) -> None:
    p = path if path is not None else CONFIG.get("enrichment_file", "")
    if p:
        ENRICH.load(p)

def describe_remote(addr: str, port: int, proto: str = "tcp") -> Dict[str, str]:
    cls, note = classify_ip(addr)
    d = {"addr": addr, "class": cls, "note": note,
         "service": ENRICH.ports.get(port) or service_name(port, proto),
         "port_class": port_class(port)}
    meta = ENRICH.lookup(addr)
    if meta:
        d.update({"label": meta.get("label", ""), "asn": meta.get("asn", ""),
                  "country": meta.get("country", ""), "risk": meta.get("risk", "")})
    return d

def class_color(cls: str) -> str:
    return {"public": C.ORANGE, "private": C.GREEN, "loopback": C.DIM,
            "link-local": C.BLUE, "cgnat": C.CYAN, "multicast": C.MAGENTA,
            "bogon": C.RED, "unspecified": C.DIM, "broadcast": C.MAGENTA}.get(cls, C.WHITE)

def state_color(state: str) -> str:
    return {"ESTABLISHED": C.GREEN, "LISTEN": C.CYAN, "UNCONN": C.CYAN,
            "TIME_WAIT": C.DIM, "CLOSE_WAIT": C.ORANGE, "SYN_SENT": C.YELLOW,
            "SYN_RECV": C.RED, "NEW_SYN_RECV": C.RED, "FIN_WAIT1": C.DIM,
            "FIN_WAIT2": C.DIM, "LAST_ACK": C.DIM}.get(state, C.WHITE)

def classify_report(flows: List[Flow]) -> Dict[str, Any]:
    """Aggregate remote-endpoint classes, services and enrichment hits."""
    by_class: Counter = Counter()
    remotes: Dict[str, Dict[str, Any]] = {}
    services: Counter = Counter()
    listen_services: Counter = Counter()
    for f in flows:
        if f.is_listener:
            listen_services[(f.proto, f.lport, service_name(f.lport, f.proto) or "?")] += 1
            continue
        if f.raddr in ("0.0.0.0", "::"):
            continue
        d = remotes.get(f.raddr)
        if d is None:
            d = describe_remote(f.raddr, f.rport, f.proto)
            d["count"] = 0
            d["ports"] = set()
            d["processes"] = set()
            remotes[f.raddr] = d
            by_class[d["class"]] += 1
        d["count"] += 1
        d["ports"].add(f.rport)
        if f.process:
            d["processes"].add(f.process)
        svc = service_name(f.rport, f.proto)
        services[f"{f.rport}/{svc or '?'}"] += 1
    for d in remotes.values():
        d["ports"] = sorted(d["ports"])
        d["processes"] = sorted(d["processes"])
    return {"by_class": dict(by_class), "remotes": remotes,
            "services": services.most_common(), "listen_services": listen_services}
