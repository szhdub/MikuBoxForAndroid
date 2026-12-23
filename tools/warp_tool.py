"""Zero-install WARP toolkit: identity generation and active endpoint discovery.

Runs on Python 3 standard library only (no pip, no JDK, no Android SDK, no Go).
Mirrors the Kotlin implementation in app/src/main/java/top/nkbe/mikubox/warp/.

Usage:
    python tools/warp_tool.py verify
    python tools/warp_tool.py identity --out out
    python tools/warp_tool.py find --out out
    python tools/warp_tool.py config --identity out/warp_identity.json --endpoint 162.159.192.1:2408 --out out
"""
import argparse
import base64
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import warp_verify as wv

WARP_PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
REG_URLS = (
    "https://api.cloudflareclient.com/v0a4471/reg",
    "https://api.devices.cloudflareclient.com/v0a4471/reg",
)
DEFAULT_RANGES = (
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/22",
    "2606:4700:d0::/64",
    "2606:4700:d1::/64",
)
DEFAULT_PORTS = (2408, 500, 1701, 4500)
ALL_PORTS = (
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939,
    942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
    1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581,
    3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281,
    7559, 8319, 8742, 8854, 8886,
)
MAX_POOLS = 256


def clamp_keypair(raw):
    return bytes([raw[0] & 248]) + raw[1:31] + bytes([(raw[31] & 127) | 64])


def parse_endpoint_host(host_text, default_ports):
    """Parse Cloudflare's endpoint.host ('engage.cloudflareclient.com:2408') and ports list."""
    host = host_text.strip()
    port = default_ports[0] if default_ports else 2408
    if host.startswith("["):
        close = host.find("]")
        if close >= 0:
            tail = host[close + 1:]
            if tail.startswith(":"):
                port = int(tail[1:])
            host = host[1:close]
    elif host.count(":") == 1:
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            host, port = left, int(right)
    return host, port


def generate_identity(out_dir=None, quiet=False):
    """Register a fresh WARP identity and optionally persist JSON + WireGuard config."""
    priv = clamp_keypair(os.urandom(32))
    pub = wv.x25519(priv, b"\x09" + b"\0" * 31)
    body = json.dumps({
        "key": base64.b64encode(pub).decode(),
        "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000+08:00"),
        "model": "PC",
        "serial_number": os.urandom(8).hex(),
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
    }).encode()
    headers = {
        "User-Agent": "WARP for Android",
        "CF-Client-Version": "a-6.35-4471",
        "Content-Type": "application/json; charset=UTF-8",
    }
    last_error = None
    data = None
    for url in REG_URLS:
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode())
            break
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last_error = exc
    if data is None:
        raise RuntimeError("WARP registration failed: %s" % last_error)

    cfg = data["config"]
    peer = cfg["peers"][0]
    ep = peer["endpoint"]
    ports = ep.get("ports") or [2408, 500, 1701, 4500]
    endpoint_host, endpoint_port = parse_endpoint_host(ep.get("host", ""), ports)
    reserved = base64.b64decode(cfg.get("client_id", "") + "===")[:3]
    if len(reserved) != 3:
        raise RuntimeError("WARP response missing config.client_id (reserved)")
    addresses = cfg["interface"]["addresses"]
    identity = {
        "private_key": base64.b64encode(priv).decode(),
        "public_key": base64.b64encode(pub).decode(),
        "peer_public_key": peer["public_key"],
        "reserved": list(reserved),
        "reserved_b64": base64.b64encode(reserved).decode(),
        "device_id": data.get("id", ""),
        "license": data.get("account", {}).get("license", ""),
        "token": data.get("token", ""),
        "ipv4": addresses.get("v4", ""),
        "ipv6": addresses.get("v6", ""),
        "endpoint_host": endpoint_host,
        "endpoint_port": endpoint_port,
        "endpoint_ports": ports,
    }
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "warp_identity.json"), "w", encoding="utf-8") as f:
            json.dump(identity, f, indent=2, ensure_ascii=False)
        with open(os.path.join(out_dir, "warp.conf"), "w", encoding="utf-8") as f:
            f.write(render_config(identity, "%s:%d" % (endpoint_host, endpoint_port)))
    if not quiet:
        print("IDENTITY OK: %s | %s | %s:%d | license=%s" % (
            identity["device_id"], identity["ipv4"],
            identity["endpoint_host"], identity["endpoint_port"], identity["license"]))
        if out_dir:
            print("  saved: %s" % os.path.join(out_dir, "warp_identity.json"))
            print("  saved: %s" % os.path.join(out_dir, "warp.conf"))
    return identity


def render_config(identity, endpoint):
    host, port = endpoint.rsplit(":", 1) if ":" in endpoint else (endpoint, "2408")
    lines = [
        "[Interface]",
        "PrivateKey = %s" % identity["private_key"],
        "Address = %s/32" % identity["ipv4"],
    ]
    if identity.get("ipv6"):
        lines.append("Address = %s/128" % identity["ipv6"])
    lines += [
        "DNS = 1.1.1.1, 2606:4700:4700::1111",
        "MTU = 1280",
        "",
        "[Peer]",
        "PublicKey = %s" % identity["peer_public_key"],
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "Endpoint = %s:%s" % (host, port),
        "Reserved = %s" % ",".join(str(b) for b in identity["reserved"]),
        "PersistentKeepalive = 25",
    ]
    return "\n".join(lines) + "\n"


def parse_range_line(line):
    """Return (ip_network, explicit_port) or None."""
    token = line.split("#", 1)[0].strip()
    if not token:
        return None
    explicit_port = None
    if token.startswith("["):
        end = token.find("]")
        if end > 0:
            tail = token[end + 1:]
            if tail.startswith(":") and tail[1:].isdigit():
                explicit_port = int(tail[1:])
            token = token[1:end]
    elif token.count(":") == 1 and token.rsplit(":", 1)[1].isdigit():
        token, port_text = token.rsplit(":", 1)
        explicit_port = int(port_text)
    try:
        return ipaddress.ip_network(token, strict=False), explicit_port
    except ValueError:
        return None


def build_pools(lines):
    """Expand CIDR lines into bounded random-sampling pools (IPv4 /24 and IPv6 prefixes)."""
    pools = []
    for line in lines:
        parsed = parse_range_line(line)
        if parsed is None:
            continue
        net, port = parsed
        if isinstance(net, ipaddress.IPv6Network):
            pools.append({"v6": True, "net": net, "port": port, "used": set()})
            continue
        if net.prefixlen > 24:
            pools.append({"v6": False, "net": net, "port": port, "used": set()})
            continue
        blocks = list(net.subnets(new_prefix=24))
        if len(blocks) > MAX_POOLS:
            blocks = random.sample(blocks, MAX_POOLS)
        for block in blocks:
            pools.append({"v6": False, "net": block, "port": port, "used": set()})
    if len(pools) > MAX_POOLS:
        pools = random.sample(pools, MAX_POOLS)
    return pools


def next_address(pool):
    net = pool["net"]
    used = pool["used"]
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen < 120:
        for _ in range(64):
            candidate = ipaddress.IPv6Address(int(net.network_address) | random.getrandbits(128 - net.prefixlen))
            if candidate not in used:
                used.add(candidate)
                return str(candidate)
        return None
    hosts = list(net.hosts())
    if not hosts:
        return None
    for _ in range(64):
        candidate = random.choice(hosts)
        if candidate not in used:
            used.add(candidate)
            return str(candidate)
    for candidate in hosts:
        if candidate not in used:
            used.add(candidate)
            return str(candidate)
    return None


def probe_target(target, timeout_ms, attempts, junk_mode, stop_event):
    """Send WireGuard initiation(s) and accept only mac1-authenticated responses."""
    host, port = target
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    address = (host, port)
    answered, best_latency = 0, None
    for _ in range(attempts):
        if stop_event.is_set():
            return None
        init, sender, pub = wv.make_initiation()
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout_ms / 1000.0)
        try:
            if junk_mode:
                for _ in range(4):
                    sock.sendto(os.urandom(40 + random.randrange(31)), address)
            start = time.monotonic()
            sock.sendto(init, address)
            for _ in range(8 if junk_mode else 3):
                try:
                    data, _ = sock.recvfrom(256)
                except socket.timeout:
                    break
                latency = int((time.monotonic() - start) * 1000)
                if wv.valid_response(data, sender, pub):
                    answered += 1
                    best_latency = latency if best_latency is None else min(best_latency, latency)
                    break
        except OSError:
            return None
        finally:
            sock.close()
    if answered == 0:
        return None
    return {
        "address": host,
        "port": port,
        "display": "%s:%d" % (host, port) if ":" not in host else "[%s]:%d" % (host, port),
        "latencyMs": best_latency,
        "lossPercent": int(100.0 * (attempts - answered) / attempts),
    }


def find_endpoints(ranges, ports, rounds=3, per_pool=16, concurrency=48,
                   timeout_ms=1200, attempts=2, junk=False, junk_fallback=True,
                   out_dir=None, quiet=False):
    pools = build_pools(ranges)
    if not pools:
        raise RuntimeError("IP list is empty or malformed")
    seen = set()
    targets = []
    for _ in range(max(1, rounds)):
        for pool in pools:
            for _ in range(max(1, per_pool)):
                addr = next_address(pool)
                if addr is None:
                    continue
                port_list = [pool["port"]] if pool["port"] else ports
                for port in port_list:
                    key = (addr, port)
                    if key not in seen:
                        seen.add(key)
                        targets.append(key)
    if not quiet:
        print("DISCOVERY: %d pools, %d targets, %d ports, concurrency=%d, junk=%s" % (
            len(pools), len(targets), len(ports), concurrency, junk))

    hits = {}
    lock = threading.Lock()
    stop_event = threading.Event()

    def run_pass(junk_mode, total_hint):
        done = [0]
        work = list(targets)
        def worker():
            while work and not stop_event.is_set():
                with lock:
                    if not work:
                        return
                    target = work.pop()
                result = probe_target(target, timeout_ms, attempts, junk_mode, stop_event)
                with lock:
                    done[0] += 1
                    if result:
                        key = result["display"]
                        prev = hits.get(key)
                        if prev is None or (result["lossPercent"], result["latencyMs"]) < (prev["lossPercent"], prev["latencyMs"]):
                            hits[key] = result
                            if not quiet:
                                print("  VERIFIED: %s  %dms  loss=%d%%" % (
                                    result["display"], result["latencyMs"], result["lossPercent"]), flush=True)
                    if not quiet and (done[0] % 16 == 0 or done[0] == len(targets)):
                        print("  progress %d/%d  confirmed=%d" % (done[0], len(targets), len(hits)), flush=True)
        threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, min(128, concurrency)))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    run_pass(junk, len(targets))
    if not junk and junk_fallback and not hits and not stop_event.is_set():
        if not quiet:
            print("  no plain WireGuard answers; retrying AmneziaWG junk (Jc=4, 40-70B)", flush=True)
        run_pass(True, len(targets))
    sorted_hits = sorted(hits.values(), key=lambda h: (h["lossPercent"], h["latencyMs"]))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, "warp_endpoints.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(sorted_hits, f, indent=2)
        if not quiet:
            print("  saved: %s" % path)
    if not quiet:
        print("DISCOVERY DONE: %d confirmed endpoints" % len(sorted_hits))
    return sorted_hits


def load_lines(values):
    result = []
    for value in values:
        if os.path.isfile(value):
            with open(value, "r", encoding="utf-8") as f:
                result.extend(f.read().splitlines())
        else:
            result.extend(value.split(","))
    return [line.strip() for line in result if line.strip() and not line.strip().startswith("#")]


def parse_ports(values, use_all=False):
    if use_all:
        return list(ALL_PORTS)
    ports = []
    for value in values:
        for part in value.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                lo, hi = part.split("-", 1)
                ports.extend(range(int(lo), int(hi) + 1))
            else:
                ports.append(int(part))
    return [p for p in dict.fromkeys(ports) if 1 <= p <= 65535] or list(DEFAULT_PORTS)


def main():
    parser = argparse.ArgumentParser(description="Zero-install WARP identity + endpoint toolkit")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("verify", help="Run RFC 7693/7748/8439 crypto vectors")

    p_id = sub.add_parser("identity", help="Generate a WARP identity and WireGuard config")
    p_id.add_argument("--out", default=None, help="Output directory for warp_identity.json and warp.conf")
    p_id.add_argument("--quiet", action="store_true")

    p_find = sub.add_parser("find", help="Discover active WARP endpoints")
    p_find.add_argument("--ranges", nargs="+", default=list(DEFAULT_RANGES), help="CIDR lines or file paths")
    p_find.add_argument("--ports", nargs="+", default=[",".join(map(str, DEFAULT_PORTS))], help="Port list, ranges, or file")
    p_find.add_argument("--all-ports", action="store_true", help="Use all 54 known WARP ports")
    p_find.add_argument("--rounds", type=int, default=3)
    p_find.add_argument("--per-pool", type=int, default=16)
    p_find.add_argument("--concurrency", type=int, default=48)
    p_find.add_argument("--timeout", type=int, default=1200, help="Socket timeout in ms")
    p_find.add_argument("--attempts", type=int, default=2)
    p_find.add_argument("--junk", action="store_true", help="Start in AmneziaWG junk mode")
    p_find.add_argument("--no-junk-fallback", action="store_true")
    p_find.add_argument("--out", default=None, help="Output directory for warp_endpoints.json")
    p_find.add_argument("--quiet", action="store_true")

    p_cfg = sub.add_parser("config", help="Render a WireGuard config from a saved identity")
    p_cfg.add_argument("--identity", required=True)
    p_cfg.add_argument("--endpoint", required=True, help="host:port")
    p_cfg.add_argument("--out", default=".", help="Output directory")

    args = parser.parse_args()
    if args.cmd == "verify":
        wv.run_vectors()
    elif args.cmd == "identity":
        generate_identity(args.out, args.quiet)
    elif args.cmd == "find":
        find_endpoints(
            load_lines(args.ranges), parse_ports(args.ports, args.all_ports),
            rounds=args.rounds, per_pool=args.per_pool, concurrency=args.concurrency,
            timeout_ms=args.timeout, attempts=args.attempts, junk=args.junk,
            junk_fallback=not args.no_junk_fallback, out_dir=args.out, quiet=args.quiet,
        )
    elif args.cmd == "config":
        with open(args.identity, "r", encoding="utf-8") as f:
            identity = json.load(f)
        os.makedirs(args.out, exist_ok=True)
        path = os.path.join(args.out, "warp.conf")
        with open(path, "w", encoding="utf-8") as f:
            f.write(render_config(identity, args.endpoint))
        print("saved: %s" % path)


if __name__ == "__main__":
    main()
