#!/usr/bin/env python3
"""
WiFi / Network Monitor — a professional, dark-themed live network dashboard.

Zero third-party dependencies. Pure Python standard library (tkinter + ctypes).

What it monitors:
  * LAN latency   — ICMP pings to your default gateway (router health)
  * WAN latency   — ICMP pings to an internet host (default 1.1.1.1)
  * Jitter        — variation in WAN latency over the window
  * Packet loss   — failed probes (per-window and per-session)
  * Percentiles   — p50 / p95 / p99 WAN and LAN latency
  * Score         — ISP-style 0-100 connection quality score (latency +
                    jitter + loss blend)
  * DNS latency   — real raw-UDP DNS query round-trip time
  * WiFi details  — SSID, signal %, channel, link speed (needs elevation
                    or Location permission on Windows 11; degrades gracefully)
  * Path MTU      — DF-flagged fragmentation probe + PMTUD blackhole check
                    (--mtu HOST, or the 'MTU probe' button)

Separating LAN from WAN tells you WHERE the problem is:
    LAN ok  + WAN ok   ->  ONLINE
    LAN ok  + WAN bad  ->  "No internet" (router fine, ISP/VPN issue)
    LAN bad            ->  OFFLINE (router/cable/wifi problem)

Usage:
  python network_monitor.py                 # launch dashboard
  python network_monitor.py --interval 2    # probe every 2 s
  python network_monitor.py --wan 9.9.9.9   # different WAN probe host
  python network_monitor.py --no-gui        # headless diagnostic mode (5 s)
  python network_monitor.py --mtu           # path-MTU / PMTUD probe to gateway
  python network_monitor.py --mtu 9.9.9.9   # path-MTU probe to a specific host
"""

import argparse
import csv
import ctypes
import json
import os
import re
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import tkinter.messagebox as messagebox
from collections import deque, namedtuple

# ---------------------------------------------------------------------------
# Platform helpers (Windows-first, graceful elsewhere)
# ---------------------------------------------------------------------------

IS_WINDOWS = sys.platform == "win32"
# Prevent console windows when running under pythonw (windowless launcher):
# console subprocesses (route, netsh, …) would otherwise flash a new cmd window
# on every call. 0 is a no-op on POSIX and inside console sessions.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# ---- ICMP via iphlpapi (no ping.exe parsing, locale-independent) -----------

if IS_WINDOWS:
    _icmp = ctypes.windll.iphlpapi
    _kernel32 = ctypes.windll.kernel32
    _icmp.IcmpCreateFile.restype = ctypes.c_void_p
    _icmp.IcmpSendEcho.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint16,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
    ]
    _icmp.IcmpCloseHandle.argtypes = [ctypes.c_void_p]

    # Live throughput: GetBestRoute + GetIfEntry2. The counters are read from
    # a raw buffer at fixed offsets — a hand-written ctypes MIB_IF_ROW2
    # struct misaligns them (see DEVLOG).
    _icmp.GetBestRoute.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    _icmp.GetBestRoute.restype = ctypes.c_uint32
    _icmp.GetIfEntry2.argtypes = [ctypes.c_void_p]
    _icmp.GetIfEntry2.restype = ctypes.c_uint32

    class _MIB_IPFORWARDROW(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint32) for n in (
            "dwForwardDest", "dwForwardMask", "dwForwardPolicy", "dwForwardNextHop",
            "dwForwardIfIndex", "dwForwardType", "dwForwardProto", "dwForwardAge",
            "dwForwardNextHopAS", "dwForwardMetric1", "dwForwardMetric2",
            "dwForwardMetric3", "dwForwardMetric4", "dwForwardMetric5")]

    class _IP_OPTION_INFORMATION(ctypes.Structure):
        _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte),
                    ("Flags", ctypes.c_ubyte), ("OptionsSize", ctypes.c_ubyte),
                    ("OptionsData", ctypes.c_void_p)]

    class _ICMP_ECHO_REPLY(ctypes.Structure):
        _fields_ = [("Address", ctypes.c_uint32), ("Status", ctypes.c_uint32),
                    ("RoundTripTime", ctypes.c_uint32), ("DataSize", ctypes.c_uint16),
                    ("Reserved", ctypes.c_uint16), ("Data", ctypes.c_void_p),
                    ("Options", ctypes.c_void_p)]


DEFAULT_PAYLOAD = b"network-monitor-32-byte-payload!"

# Windows ICMP status codes we care about (iphlpapi's IP_STATUS enum):
IP_PACKET_TOO_BIG = 11009  # a router sent back ICMP "fragmentation needed"
IP_REQ_TIMED_OUT = 11010   # silent drop — with DF set, smells like a PMTUD blackhole


def icmp_probe(ip_str: str, timeout_ms: int = 1500,
               payload: bytes = DEFAULT_PAYLOAD, df: bool = False) -> tuple[float | None, int | None]:
    """Send one ICMP echo. Returns (rtt_ms_or_None, status).

    status is the Windows IP_STATUS code (0 = success, 11009 = packet too
    big, 11010 = timed out, ...), -1 when no reply structure was available
    (send failure / POSIX path), or None on any local error.
    """
    if not IS_WINDOWS:
        try:
            out = subprocess.run(
                ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip_str],
                capture_output=True, text=True, timeout=timeout_ms / 1000 + 1)
            m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out.stdout, re.I)
            return (float(m.group(1)) if m else None), -1
        except Exception:
            return None, -1
    h = _icmp.IcmpCreateFile()
    try:
        dest = struct.unpack("<I", socket.inet_aton(ip_str))[0]
        data = ctypes.create_string_buffer(payload, len(payload))
        buf = ctypes.create_string_buffer(len(payload) + 512)
        opts = None
        if df:  # IP_FLAG_DF: do-not-fragment — used by the path-MTU probe
            opts = ctypes.pointer(_IP_OPTION_INFORMATION(
                Ttl=128, Tos=0, Flags=0x2, OptionsSize=0, OptionsData=None))
        n = _icmp.IcmpSendEcho(ctypes.c_void_p(h), dest, data, len(payload),
                               opts if opts else None,
                               buf, len(buf), timeout_ms)
        if not n:
            # no reply structure; GetLastError carries the ICMP status
            return None, _kernel32.GetLastError()
        reply = ctypes.cast(buf, ctypes.POINTER(_ICMP_ECHO_REPLY)).contents
        if reply.Status != 0:  # 0 == IP_SUCCESS
            return None, reply.Status
        return float(reply.RoundTripTime), 0
    except Exception:
        return None, None
    finally:
        _icmp.IcmpCloseHandle(ctypes.c_void_p(h))


def icmp_ping(ip_str: str, timeout_ms: int = 1500,
              payload: bytes = DEFAULT_PAYLOAD) -> float | None:
    """Send one ICMP echo, return RTT in ms, or None on failure/timeout."""
    rtt, _ = icmp_probe(ip_str, timeout_ms, payload)
    return rtt


def icmp_ping_confirmed(ip_str: str, timeout_ms: int = 1500,
                        payload: bytes = DEFAULT_PAYLOAD) -> float | None:
    """Ping once; on failure immediately re-probe once before giving up.

    A single dropped ICMP packet is ordinary background loss, not an
    outage — without the retry, one lost probe gets logged as an
    "Internet connectivity LOST" event plus a ~0.1s outage span.
    Returns the final RTT, or None only if both probes failed.
    """
    rtt = icmp_ping(ip_str, timeout_ms, payload)
    if rtt is None:
        rtt = icmp_ping(ip_str, timeout_ms, payload)
    return rtt


def resolve_host(host: str) -> str | None:
    """Return an IPv4 address for a target (IP passthrough or DNS lookup)."""
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host or ""):
        return host
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except Exception:
        return None


def tcp_probe(ip: str, port: int = 443, timeout: float = 1.5) -> float | None:
    """TCP connect RTT in ms, or None. Cross-check for ICMP-blocked paths."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.connect((ip, port))
        return (time.perf_counter() - t0) * 1000.0
    except Exception:
        return None
    finally:
        s.close()


def pctl(vals, q: float):
    """Nearest-rank percentile (q in 0..1) of a non-empty sequence."""
    s = sorted(vals)
    return s[min(len(s) - 1, int(len(s) * q))]


def connection_score(p50_ms: float, jitter_ms: float, loss_pct: float):
    """ISP-style connection quality score, 0-100.

    Blends three sub-scores (each 0-100, higher is better):
      latency  40% — p50 WAN RTT   (great ≈0-20 ms, poor ≈150+ ms)
      jitter   30% — mean |Δ| of consecutive WAN RTTs
      loss     30% — failed-probe percentage in the window
    Returns (total, latency_sub, jitter_sub, loss_sub).
    """
    lat = 100.0 / (1.0 + (max(0.0, p50_ms) / 70.0) ** 1.5)
    jit = 100.0 / (1.0 + (max(0.0, jitter_ms) / 30.0) ** 1.5)
    los = max(0.0, min(100.0, 100.0 * (1.0 - loss_pct / 10.0)))
    return 0.40 * lat + 0.30 * jit + 0.30 * los, lat, jit, los


def score_grade(score: float) -> tuple[str, str]:
    """Map a 0-100 score to a (letter grade, theme color)."""
    if score >= 90: return "A+", GREEN
    if score >= 80: return "A", GREEN
    if score >= 65: return "B", GREEN
    if score >= 50: return "C", YELLOW
    if score >= 35: return "D", YELLOW
    return "F", RED


def mtu_probe(ip: str, timeout_ms: int = 1000, max_payload: int = 1472) -> dict:
    """Path-MTU probe: RFC-1191-style search with do-not-fragment pings.

    Sends unfragmentable (DF) echo requests and binary-searches the largest
    payload that survives; payload + 28 bytes of IP+ICMP header = the
    reported path MTU. Also detects whether the path practices PMTUD
    (routers send back 'fragmentation needed') or silently blackholes
    oversized packets.

    Returns {ip, reachable, [mtu, exact, too_big, timeout]}.
    """
    def df_ok(size: int) -> tuple[bool, int | None]:
        if IS_WINDOWS:
            rtt, st = icmp_probe(ip, timeout_ms, b"x" * size, df=True)
            return rtt is not None, st
        cmd = ["ping", "-c", "1", "-s", str(size)]
        cmd += (["-D"] if sys.platform == "darwin" else ["-M", "do"]) + [ip]
        try:
            ok = subprocess.run(cmd, capture_output=True,
                                timeout=timeout_ms / 1000 + 1,
                                creationflags=NO_WINDOW).returncode == 0
            return ok, -1
        except Exception:
            return False, -1

    ok, st = df_ok(64)  # tiny DF ping: reachability baseline
    if not ok:
        return {"ip": ip, "reachable": False, "status": st}
    res = {"ip": ip, "reachable": True, "too_big": False, "timeout": False}

    if df_ok(max_payload)[0]:
        # even the usual Ethernet cap passes — bound it higher (jumbo LANs)
        mtu = max_payload + 28
        for size in (3972, 8972):
            ok, st = df_ok(size)
            if ok:
                mtu = size + 28
            else:
                if st == IP_PACKET_TOO_BIG: res["too_big"] = True
                elif st == IP_REQ_TIMED_OUT: res["timeout"] = True
                break
        res["mtu"], res["exact"] = mtu, mtu <= max_payload + 28
        return res

    lo, hi = 64, max_payload  # lo known-good, hi known-bad
    while hi - lo > 8:
        mid = (lo + hi) // 2
        ok, st = df_ok(mid)
        if ok:
            lo = mid
        else:
            hi = mid
            if st == IP_PACKET_TOO_BIG: res["too_big"] = True
            elif st == IP_REQ_TIMED_OUT: res["timeout"] = True
    res["mtu"], res["exact"] = lo + 28, True
    return res


IFROW_BUF = 2048  # > sizeof(MIB_IF_ROW2); counters read at fixed offsets
IFROW_IN_OCTETS = 1208   # u64 offset in the GetIfEntry2 row buffer (Win11 x64,
IFROW_OUT_OCTETS = 1280  # ABI-frozen; verified via delta-matching — see DEVLOG)
IFROW_ALIAS = 28         # c_wchar[257] interface alias


def iface_counters(dest_ip: str | None):
    """Live byte counters for the interface that routes to dest_ip.

    Returns (if_index, in_octets, out_octets, alias) or None. Windows uses
    GetBestRoute + GetIfEntry2 (raw buffer, fixed offsets — a hand-written
    MIB_IF_ROW2 struct misaligns, see DEVLOG); POSIX parses /proc/net/dev
    (summing every non-loopback interface).
    """
    if not dest_ip:
        return None
    if IS_WINDOWS:
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", dest_ip):
            dest_ip = resolve_host(dest_ip)
            if not dest_ip:
                return None
        row = _MIB_IPFORWARDROW()
        if _icmp.GetBestRoute(struct.unpack("<I", socket.inet_aton(dest_ip))[0], 0,
                              ctypes.byref(row)) != 0:
            return None
        idx = row.dwForwardIfIndex
        if not idx:
            return None
        buf = ctypes.create_string_buffer(IFROW_BUF)
        struct.pack_into("<I", buf, 8, idx)  # InterfaceIndex — all the API needs
        if _icmp.GetIfEntry2(buf) != 0:
            return None
        d = bytes(buf[:IFROW_OUT_OCTETS + 8])
        alias = d[IFROW_ALIAS:IFROW_ALIAS + 514].decode("utf-16-le", "ignore").split("\x00")[0]
        return idx, struct.unpack_from("<Q", d, IFROW_IN_OCTETS)[0], \
            struct.unpack_from("<Q", d, IFROW_OUT_OCTETS)[0], alias
    # POSIX: /proc/net/dev — bytes are fields 0 (rx) and 8 (tx) per interface
    try:
        with open("/proc/net/dev") as f:
            lines = f.readlines()[2:]
        inb = outb = 0
        for ln in lines:
            name, rest = ln.split(":", 1)
            if name.strip() == "lo":
                continue
            fields = rest.split()
            inb += int(fields[0])
            outb += int(fields[8])
        return 0, inb, outb, ""
    except (OSError, IndexError, ValueError):
        return None


# ---- Load testing: a mini-iperf in pure stdlib, plus a rude UDP blaster ----

DEFAULT_LOAD_PORT = 5215
LOAD_MAGIC = "NMLOAD/1"
MAX_LOAD_SECONDS = 300.0
_CHUNK = 256 * 1024


class _Rate:
    """Shared token-bucket rate limiter (bytes across all streams). 0 = flat out.

    Threads block on a condition until the bucket refills — sleeping per-thread
    doesn't work, because N threads sleeping in parallel would multiply the
    effective rate by N. Burst is capped at ~0.2s worth of bandwidth so a fresh
    bucket can't blast its way out of the cap at startup.
    """

    BURST_S = 0.2
    MAX_WAIT_S = 0.25

    def __init__(self, mbps: float):
        self.rate = mbps * 1e6 / 8.0 if mbps and mbps > 0 else 0.0
        self.credit = self.rate * self.BURST_S
        self.t_last = None
        self.cv = threading.Condition()

    def wait(self, n: int):
        if not self.rate:
            return
        with self.cv:
            while True:
                now = time.perf_counter()
                if self.t_last is None:
                    self.t_last = now
                # refill credit from elapsed time, capped at the burst allowance
                self.credit = min(self.credit + self.rate * (now - self.t_last),
                                  self.rate * self.BURST_S)
                self.t_last = now
                if self.credit >= n:
                    self.credit -= n
                    return
                # not enough credit yet — sleep until it accrues (lock released)
                self.cv.wait(min((n - self.credit) / self.rate, self.MAX_WAIT_S))


def load_server(port: int = DEFAULT_LOAD_PORT) -> None:
    """Act as the far end of a load test (blocking; Ctrl+C to stop).

    Deploy this on any machine across the path you want to fill: run
    `python network_monitor.py --serve`, open the port, and point a client
    at it. Protocol: each connection sends 'NMLOAD/1 <up|down> <seconds>\n'.
      up   -> server drains bytes until EOF or the deadline
      down -> server streams a preallocated buffer until the deadline
    A client opens several connections in parallel to fill the pipe.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    print(f"load-test server listening on 0.0.0.0:{port} (Ctrl+C to stop)", flush=True)
    payload = os.urandom(_CHUNK)

    def handle(conn: socket.socket):
        try:
            conn.settimeout(10)
            buf = b""
            while b"\n" not in buf and len(buf) < 128:
                part = conn.recv(64)
                if not part:
                    return
                buf += part
            parts = buf.split(b"\n", 1)[0].decode("ascii", "ignore").split()
            if len(parts) != 3 or parts[0] != LOAD_MAGIC:
                return
            direction, seconds = parts[1], float(parts[2])
            if direction not in ("up", "down") or not 0 < seconds <= MAX_LOAD_SECONDS:
                return
            conn.settimeout(30)
            if direction == "up":
                deadline = time.monotonic() + seconds + 2.0  # grace for in-flight data
                while time.monotonic() < deadline:
                    if not conn.recv(_CHUNK):
                        return
            else:
                deadline = time.monotonic() + seconds
                while time.monotonic() < deadline:
                    conn.sendall(payload)
        except OSError:
            pass  # client hung up / deadline hit — that's the normal exit
        finally:
            try:
                conn.close()
            except OSError:
                pass

    try:
        while True:
            conn, _addr = srv.accept()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
    finally:
        srv.close()


def tcp_load_client(host: str, port: int = DEFAULT_LOAD_PORT, seconds: float = 15.0,
                    streams: int = 4, direction: str = "both", mbps: float = 0.0) -> dict:
    """Fill the path to `host` with `streams` parallel TCP streams.

    Requires a peer running --serve across the path being tested. Returns
    achieved Mbps per direction, e.g. {"down": 94.2, "up": 11.5} (None = failed).
    """
    results: dict = {}
    rate = _Rate(mbps)  # one shared limiter — the cap is for the whole test, not per stream
    payload = os.urandom(_CHUNK)

    def stream(d: str) -> int:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sent = 0
        try:
            s.settimeout(30)
            s.connect((host, port))
            s.sendall(f"{LOAD_MAGIC} {d} {seconds}\n".encode())
            if d == "up":
                end = time.monotonic() + seconds
                while time.monotonic() < end:
                    s.sendall(payload)
                    sent += len(payload)
                    rate.wait(len(payload))
            else:
                end = time.monotonic() + seconds
                s.settimeout(2.0)
                while time.monotonic() < end:
                    try:
                        got = s.recv(_CHUNK)
                    except socket.timeout:
                        continue
                    if not got:
                        break
                    sent += len(got)
                    rate.wait(len(got))  # cap the download side too
        except OSError as e:
            results["error"] = str(e)
            return 0
        finally:
            try:
                s.close()
            except OSError:
                pass
        return sent

    def wave(d: str):
        totals = [0] * max(1, streams)
        threads = [threading.Thread(target=lambda i=i: totals.__setitem__(i, stream(d)),
                                    daemon=True)
                   for i in range(len(totals))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        total = sum(totals)  # aggregate across streams
        if total:
            results[d] = total * 8.0 / 1e6 / seconds

    if direction in ("down", "both"):
        wave("down")
    if direction in ("up", "both"):
        wave("up")
    return results


def udp_blast(host: str, port: int = 9, seconds: float = 10.0, mbps: float = 20.0,
              size: int = 1400) -> float | None:
    """"Rude" load: fire-and-forget UDP blast. No peer cooperation needed.

    The point is to fill the *outbound* path with junk — useful when you can't
    deploy a peer, or want to stress the link itself. Etiquette and sanity:
      * point it at a discarded/filtered port (9=discard, or a firewalled port)
        so the target doesn't answer with ICMP unreachable storms
      * keep the rate cap honest — this is a troubleshooting tool, not a weapon
    Returns achieved Mbps, or None on a network error.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rate = _Rate(mbps)
    payload = os.urandom(max(1, min(size, 65507)))
    sent, t0 = 0, time.perf_counter()
    try:
        while time.perf_counter() - t0 < seconds:
            s.sendto(payload, (host, port))
            sent += len(payload)
            rate.wait(len(payload))
        return sent * 8.0 / 1e6 / seconds
    except OSError:
        return None
    finally:
        s.close()


def bufferbloat(series: list, t0: float, t1: float, idle: float = 30.0):
    """Mean latency before vs during [t0, t1]. Returns (idle_mean|None, load_mean)."""
    pre = [s.v for s in series if s.v is not None and t0 - idle <= s.t < t0]
    load = [s.v for s in series if s.v is not None and t0 <= s.t <= t1]
    if not load:
        return None
    return (statistics.fmean(pre) if pre else None, statistics.fmean(load))


def cli_load_test(host: str, *, seconds: float, streams: int, direction: str,
                  mbps: float, rude: bool, rude_port: int) -> None:
    """Headless load test: also pings the target 1x/s and reports bufferbloat."""
    ip = resolve_host(host)
    if not ip:
        print(f"cannot resolve {host}")
        return
    samples: list[tuple[float, float | None]] = []
    stop = threading.Event()

    def sampler():
        while not stop.is_set():
            samples.append((time.time(), icmp_ping(ip, timeout_ms=1000)))
            stop.wait(1.0)

    threading.Thread(target=sampler, daemon=True).start()
    print(f"target {ip} - 5 s idle baseline...")
    time.sleep(5.0)
    t0 = time.time()
    if rude:
        got = udp_blast(ip, rude_port, seconds, mbps or 20.0)
        print(f"UDP blast: {got:.1f} Mbps sent" if got else "UDP blast failed (network error)")
    else:
        res = tcp_load_client(ip, seconds=seconds, streams=streams,
                              direction=direction, mbps=mbps)
        for d, label in (("down", "Download"), ("up", "Upload")):
            if res.get(d) is not None:
                print(f"{label:9}: {res[d]:8.1f} Mbps")
            else:
                extra = f" ({res['error']})" if res.get("error") else ""
                print(f"{label:9}: failed{extra}")
    t1 = time.time()
    time.sleep(2.0)  # let the queue drain before the last samples
    stop.set()
    pre = [v for t, v in samples if v is not None and t < t0]
    load = [v for t, v in samples if v is not None and t0 <= t <= t1]
    if pre and load:
        pi, li = statistics.fmean(pre), statistics.fmean(load)
        print(f"latency idle->loaded: {pi:.1f} -> {li:.1f} ms  "
              f"(bufferbloat +{li - pi:.1f} ms)")
    elif load:
        print(f"latency under load: {statistics.fmean(load):.1f} ms (no idle baseline)")
    else:
        print("no successful pings — target unreachable or fully saturated")


# ---- Raw UDP DNS probe (same wire-craft as our DNS benchmark) --------------

def _build_query(name: str) -> tuple[int, bytes]:
    qid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(l)]) + l.encode("ascii") for l in name.split(".") if l) + b"\x00"
    return qid, header + qname + struct.pack(">HH", 1, 1)


def dns_probe(server: str = "1.1.1.1", name: str = "www.google.com", timeout: float = 2.0) -> float | None:
    """Time a real A-record query over UDP. Returns RTT in ms or None."""
    qid, pkt = _build_query(name)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(1024)
        if len(data) < 12 or data[:2] != struct.pack(">H", qid):
            return None
        flags = (data[2] << 8) | data[3]
        if not flags & 0x8000:  # QR bit: not a response
            return None
        if flags & 0x000F:      # RCODE != NOERROR
            return None
        return (time.perf_counter() - t0) * 1000.0
    except Exception:
        return None
    finally:
        s.close()


# ---- System DNS servers via GetNetworkParams (locale-free, no admin) -------

class _IP_ADDR_STRING(ctypes.Structure):
    _fields_ = [("Next", ctypes.c_void_p), ("IpAddress", ctypes.c_char * 16),
                ("IpMask", ctypes.c_char * 16), ("Context", ctypes.c_uint32)]


class _FIXED_INFO_HEAD(ctypes.Structure):
    # HostName[132] + DomainName[132] + PIP_ADDR_STRING + IP_ADDR_STRING list
    _fields_ = [("HostName", ctypes.c_char * 132), ("DomainName", ctypes.c_char * 132),
                ("CurrentDnsServer", ctypes.c_void_p),
                ("DnsServerList", _IP_ADDR_STRING)]


def get_dns_servers() -> list[str]:
    """Return configured DNS server IPs (IPv4), best-effort."""
    if not IS_WINDOWS:
        try:
            out = subprocess.run(["resolvectl", "status"], capture_output=True, text=True,
                                 creationflags=NO_WINDOW).stdout
            return list(dict.fromkeys(re.findall(r"DNS Servers?: (\d+\.\d+\.\d+\.\d+)", out)))
        except Exception:
            return []
    try:
        buf = ctypes.create_string_buffer(4096)
        size = ctypes.c_uint(4096)
        if ctypes.windll.iphlpapi.GetNetworkParams(buf, ctypes.byref(size)) != 0:
            return []
        fi = ctypes.cast(buf, ctypes.POINTER(_FIXED_INFO_HEAD)).contents
        out, node = [], ctypes.cast(ctypes.byref(fi.DnsServerList), ctypes.c_void_p)
        while node:
            ips = ctypes.cast(node, ctypes.POINTER(_IP_ADDR_STRING)).contents
            ip = ips.IpAddress.decode("ascii", "ignore").strip()
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
                out.append(ip)
            node = ips.Next
        return out
    except Exception:
        return []


# ---- Default gateway (parse `route print`; IP literals are locale-free) ----

def get_default_gateway() -> str | None:
    if not IS_WINDOWS:
        try:
            out = subprocess.run(["ip", "route", "show", "default"],
                                 capture_output=True, text=True, creationflags=NO_WINDOW).stdout
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            return m.group(1) if m else None
        except Exception:
            return None
    try:
        out = subprocess.run(["route", "print", "-4", "0.0.0.0"],
                             capture_output=True, text=True, timeout=10,
                             creationflags=NO_WINDOW).stdout
        rows = re.findall(
            r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)\s+(\S+)\s+(\d+)\s*$", out, re.M)
        best_ip, best_metric = None, None
        for gw, _iface, metric in rows:
            if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", gw):
                continue  # "On-link" (VPN tunnel) — not pingeable
            m = int(metric)
            if best_metric is None or m < best_metric:
                best_ip, best_metric = gw, m
        return best_ip
    except Exception:
        return None


# ---- WiFi details (best effort; needs elevation / Location on Win11) -------

def query_wifi_native() -> dict | None:
    """Read WiFi state via wlanapi.dll (locale-free). Needs elevation on Win 11.

    Layout verified empirically against netsh ground truth (Win 11; the
    documented struct differs): isState@0, strProfileName@8 (512 B), then the
    connection DOT11_SSID (located by pattern-scan for robustness), followed
    by dot11BssType@+0, BSSID@+4 (6 B), dot11BssPhyType@+48, ulPhyId@+52,
    wlanSignalQuality@+56, rx/tx rate in kbps@+60/+64 — relative to the SSID
    offset. Channel is not present; band is derived from the PHY type.
    """
    if not IS_WINDOWS:
        return None
    try:
        wlan = ctypes.windll.wlanapi
        h = ctypes.c_void_p()
        ver = ctypes.c_uint32(2)
        if wlan.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(h)) != 0:
            return None
        try:
            plist = ctypes.c_void_p()
            # fills a WLAN_INTERFACE_INFO_LIST: DWORD dwNumberOfItems, DWORD dwIndex, entries
            if wlan.WlanEnumInterfaces(h, None, ctypes.byref(plist)) != 0 or not plist.value:
                return None
            count = int.from_bytes(ctypes.string_at(plist.value, 4), "little")
            info_size = 16 + 512 + 4  # GUID + WCHAR[256] + enum (WLAN_INTERFACE_INFO)
            best = None
            for i in range(count):
                guid = (ctypes.c_char * 16).from_buffer_copy(
                    ctypes.string_at(plist.value + 8 + i * info_size, 16))
                size, data = ctypes.c_uint32(), ctypes.c_void_p()
                # opcode 7 = wlan_intf_opcode_current_connection
                if wlan.WlanQueryInterface(h, guid, 7, None, ctypes.byref(size),
                                           ctypes.byref(data), None) != 0 or not data.value:
                    continue
                try:
                    raw = ctypes.string_at(data.value, size.value)
                    if len(raw) < 120:
                        continue
                    if int.from_bytes(raw[0:4], "little") != 1:  # not connected
                        continue
                    # locate the connection DOT11_SSID: uSSIDLength (1..32) followed
                    # by printable ASCII and a NUL (scan backwards past profile name)
                    ssid_off = None
                    for off in range(min(len(raw) - 40, 600), 8, -4):
                        n = int.from_bytes(raw[off:off + 4], "little")
                        if 1 <= n <= 32:
                            chunk = raw[off + 4:off + 4 + n]
                            if all(32 <= c < 127 for c in chunk) and raw[off + 4 + n] == 0:
                                ssid_off = off
                                break
                    if ssid_off is None:
                        continue
                    info = {"ssid": raw[ssid_off + 4:ssid_off + 4 +
                                        int.from_bytes(raw[ssid_off:ssid_off + 4], "little")
                                        ].decode("ascii")}
                    sig = int.from_bytes(raw[ssid_off + 56:ssid_off + 60], "little")
                    if not 0 <= sig <= 100:
                        continue
                    info["signal"] = sig
                    phy = int.from_bytes(raw[ssid_off + 48:ssid_off + 52], "little")
                    if phy in (1, 2, 5, 6):
                        info["band"] = "2.4 GHz"
                    elif phy in (4, 7, 8):
                        info["band"] = "5 GHz"
                    elif phy == 9:
                        info["band"] = "6 GHz"
                    rx = int.from_bytes(raw[ssid_off + 60:ssid_off + 64], "little")
                    tx = int.from_bytes(raw[ssid_off + 64:ssid_off + 68], "little")
                    if 1_000 <= rx <= 10_000_000:
                        info["rx"] = f"{rx / 1000:g} Mbps"
                    if 1_000 <= tx <= 10_000_000:
                        info["tx"] = f"{tx / 1000:g} Mbps"
                    best = info
                finally:
                    wlan.WlanFreeMemory(ctypes.c_void_p(data.value))
            return best
        finally:
            wlan.WlanCloseHandle(h, None)
    except Exception:
        return None


def query_wifi() -> dict | None:
    """Best-effort WiFi info: native API first, netsh as fallback."""
    native = query_wifi_native()
    if native:
        return native
    try:
        out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                             capture_output=True, text=True, timeout=8,
                             creationflags=NO_WINDOW).stdout
    except Exception:
        return None
    low = out.lower()
    if not out.strip() or "no wireless interface" in low or "location permission" in low \
            or "requires elevation" in low or "returns error" in low:
        return None
    info = {}
    for line in out.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key, val = key.strip().lower(), val.strip()
        if key == "ssid" or (key.endswith("ssid") and "bssid" not in key):
            info["ssid"] = val
        elif "signal" in key and "%" in val:
            try:
                info["signal"] = int(re.search(r"(\d+)", val).group(1))
            except Exception:
                pass
        elif "channel" in key:
            info["channel"] = val
        elif "band" in key:
            info["band"] = val
        elif "receive rate" in key:
            info["rx"] = val
        elif "transmit rate" in key:
            info["tx"] = val
        elif key == "description":
            info["adapter"] = val
    return info or None


# ---------------------------------------------------------------------------
# Shared state + collector thread
# ---------------------------------------------------------------------------

Sample = namedtuple("Sample", "t v")


MAX_LOG_BYTES = 64 * 1024 * 1024  # roll a day's log file if it grows past this


class State:
    def __init__(self, window: int):
        self.lock = threading.Lock()
        self.window = window
        self.lan = deque(maxlen=window)
        self.wan = deque(maxlen=window)
        self.extra = deque(maxlen=window)
        self.dns = deque(maxlen=window)
        self.signal = deque(maxlen=window)
        self.events = deque(maxlen=100)
        self.load_spans = deque(maxlen=50)  # [t0, t1|None, label] load-test windows
        self.load_active = False
        self.wan_outage_spans = deque(maxlen=200)  # [t0, t1|None] — shaded on graphs
        self.lan_outage_spans = deque(maxlen=200)
        self.wan_down_since = None  # tick time the current outage began, if any
        self.lan_down_since = None
        self.closed_outages = deque(maxlen=200)  # (kind, t0, t1) → outages.jsonl
        self.rate_down = deque(maxlen=window)  # interface Mbps, sampled per tick
        self.rate_up = deque(maxlen=window)
        self.wifi = None
        self.gateway = None
        self.wan_host = None
        self.extra_host = None
        self.wifi_available = None  # None = unknown, False = unavailable
        self.dns_server = None
        self.start_time = time.time()
        self.counts = {"wan_sent": 0, "wan_recv": 0, "lan_sent": 0, "lan_recv": 0,
                       "extra_sent": 0, "extra_recv": 0}
        self._lan_ok = self._wan_ok = self._extra_ok = None
        self.wan_tcp_ok = None  # WAN TCP:443 cross-check; None = unknown/n.a.
        self._signal_warned = False
        self.last_score = None  # latest connection score (set by the GUI refresh)

    def add_event(self, msg: str, kind: str = "info"):
        self.events.append(Sample(time.strftime("%H:%M:%S"), (msg, kind)))

    def record(self, deq, v):
        with self.lock:
            deq.append(Sample(time.time(), v))

    def check_transitions(self, lan_ok: bool, wan_ok: bool,
                          extra_ok: bool | None = None,
                          extra_label: str | None = None,
                          extra_tcp_ok: bool | None = None):
        if self._lan_ok is not None:
            if self._lan_ok and not lan_ok:
                self.add_event("Connection to router LOST", "bad")
            elif not self._lan_ok and lan_ok:
                self.add_event("Router connection restored", "good")
            # if the whole link dropped, the LAN-lost event already covers it
            if self._wan_ok and not wan_ok and lan_ok:
                self.add_event("Internet connectivity LOST", "bad")
            elif not self._wan_ok and wan_ok and self._lan_ok:
                self.add_event("Internet connectivity restored", "good")
        if extra_ok is not None and self._extra_ok is not None and extra_label:
            if self._extra_ok and not extra_ok:
                if extra_tcp_ok:
                    self.add_event(f"Custom target {extra_label} LOST — but the TCP "
                                   "probe is still reachable; ICMP is likely "
                                   "blocked/rate-limited and the target is up",
                                   "warn")
                elif extra_tcp_ok is not None:
                    self.add_event(f"Custom target {extra_label} LOST "
                                   "(ICMP and TCP probe both failed)", "bad")
                else:
                    self.add_event(f"Custom target {extra_label} LOST", "bad")
            elif not self._extra_ok and extra_ok:
                self.add_event(f"Custom target {extra_label} restored", "good")
        self._lan_ok, self._wan_ok = lan_ok, wan_ok
        self._extra_ok = extra_ok if extra_ok is not None else self._extra_ok
        # outage windows for graph shading + the persisted outage history
        now = time.time()
        with self.lock:
            self._track_outage(wan_ok, "wan", now)
            self._track_outage(lan_ok, "lan", now)

    def _track_outage(self, ok: bool, kind: str, now: float):
        """Open/close an outage span; call under self.lock, once per tick."""
        spans = self.wan_outage_spans if kind == "wan" else self.lan_outage_spans
        since = self.wan_down_since if kind == "wan" else self.lan_down_since
        if not ok:
            if since is None:
                if kind == "wan":
                    self.wan_down_since = now
                else:
                    self.lan_down_since = now
                spans.append([now, None])
        elif since is not None:
            if kind == "wan":
                self.wan_down_since = None
            else:
                self.lan_down_since = None
            if spans and spans[-1][1] is None:
                spans[-1][1] = now
            self.closed_outages.append((kind, since, now))


class Collector(threading.Thread):
    def __init__(self, state: State, interval: float, wan_host: str, dns_server: str,
                 dns_name: str, extra_host: str | None = None,
                 extra_tcp_port: int = 443):
        super().__init__(daemon=True)
        self.state = state
        self.interval = interval
        self.wan_host = wan_host
        self.extra_host = extra_host
        self.extra_tcp_port = extra_tcp_port
        self.dns_server = dns_server
        self.dns_name = dns_name
        self.stop_flag = threading.Event()
        self._tick = 0
        self._began = False
        self._wan_ip = None    # resolved IPv4 for the WAN target
        self._extra_ip = None  # resolved IPv4 for the custom target
        self._last_tcp_check = 0.0
        self._last_extra_tcp = None  # TCP cross-check RTT for the custom target
        self._tp = None  # (t, if_index, in_octets, out_octets) baseline for rates
        self._last_rate = (None, None)  # (down_mbps, up_mbps) for the CSV row
        self._iface_noted = False
        # CSV logging (one file per day; rolls at midnight or 64 MB)
        self.log_flag = threading.Event()
        self.log_file = None
        self.log_path = None
        self._log_date = None
        self._log_rows = 0
        self._last_dns = None
        self._last_signal = None

    def _resolve_targets(self, st: State) -> None:
        """Resolve hostname targets to IPs (no-op for IP literals)."""
        ip = resolve_host(self.wan_host)
        if ip:
            self._wan_ip = ip
        if self.extra_host:
            ip = resolve_host(self.extra_host)
            if ip:
                self._extra_ip = ip
        else:
            self._extra_ip = None

    def set_targets(self, wan_host: str, extra_host: str | None) -> bool:
        """Live-update probe targets (thread-safe; called from the GUI)."""
        wan_host = (wan_host or "").strip()
        if not wan_host:
            return False
        st = self.state
        self.wan_host = wan_host
        self._wan_ip = None
        if extra_host != self.extra_host:
            self.extra_host = extra_host
            self._extra_ip = None
            with st.lock:
                st.extra.clear()
        st.wan_host = wan_host
        st.extra_host = extra_host
        self._resolve_targets(st)
        msg = f"Targets set — WAN {wan_host} ({self._wan_ip or 'unresolved'})"
        if extra_host:
            msg += f"; custom {extra_host} ({self._extra_ip or 'unresolved'})"
            if self.extra_tcp_port:
                msg += f"; TCP cross-check :{self.extra_tcp_port}"
        st.add_event(msg, "info")
        return True

    def set_extra_tcp_port(self, port: int) -> bool:
        """Live-update the custom target's TCP cross-check port (0 disables)."""
        if not (isinstance(port, int) and 0 <= port <= 65535):
            return False
        self.extra_tcp_port = port
        self.state.add_event("Custom-target TCP cross-check "
                             + (f"set to port {port}" if port else "disabled"),
                             "info")
        return True

    def set_dns(self, server: str) -> bool:
        """Live-update the DNS probe target ('auto' = re-detect system DNS)."""
        server = (server or "").strip() or "auto"
        st = self.state
        self.dns_server = server
        if server == "auto":
            st.dns_server = None
            servers = get_dns_servers()
            if servers:
                st.dns_server = servers[0]
            st.add_event(f"DNS probe target: {st.dns_server or '1.1.1.1 (fallback)'} (system)",
                         "info")
        else:
            st.dns_server = server
            ip = resolve_host(server)
            if ip:
                st.add_event(f"DNS probe target: {server}" + (f" ({ip})" if ip != server else ""),
                             "info")
            else:
                st.add_event(f"DNS probe target: {server} — not resolvable yet", "warn")
        return True

    def run(self):
        st = self.state
        if not self._began:
            self._began = True
            st.wan_host = self.wan_host
            st.extra_host = self.extra_host
            st.gateway = get_default_gateway()
            if st.gateway:
                st.add_event(f"Monitoring started — gateway {st.gateway}, WAN host {self.wan_host}")
            else:
                st.add_event("Monitoring started — gateway not found, WAN-only mode")

        while not self.stop_flag.is_set():
            t0 = time.perf_counter()

            if self._tick % 30 == 0:
                gw = get_default_gateway()
                if gw != st.gateway:
                    st.gateway = gw
                    if gw:
                        st.add_event(f"Default gateway changed to {gw}")
                if self.dns_server == "auto":
                    servers = get_dns_servers()
                    if servers and servers[0] != st.dns_server:
                        st.dns_server = servers[0]
                        st.add_event(f"DNS probe target: {st.dns_server} (system)", "info")
                self._resolve_targets(st)  # pick up DNS changes for hostname targets

            if self._wan_ip is None:
                self._resolve_targets(st)

            # confirmed pings: one dropped packet must not read as "down"
            lan_rtt = icmp_ping_confirmed(st.gateway) if st.gateway else None
            wan_rtt = icmp_ping_confirmed(self._wan_ip) if self._wan_ip else None
            extra_rtt = icmp_ping_confirmed(self._extra_ip) if self._extra_ip else None
            # cross-check for the custom target: when ICMP fails, try a TCP
            # connect so ICMP rate-limiting doesn't read as "target down".
            # Only probed on ICMP failure — a healthy ICMP answer already
            # proves the host is up. Result goes to the extra_tcp_ms column.
            extra_tcp_rtt = None
            if self.extra_host and self._extra_ip and self.extra_tcp_port:
                if extra_rtt is None:
                    extra_tcp_rtt = tcp_probe(self._extra_ip, self.extra_tcp_port)
                self._last_extra_tcp = extra_tcp_rtt
            with st.lock:
                st.counts["lan_sent"] += 1
                st.counts["wan_sent"] += 1
                st.counts["lan_recv"] += lan_rtt is not None
                st.counts["wan_recv"] += wan_rtt is not None
                if self.extra_host:
                    st.counts["extra_sent"] += 1
                    st.counts["extra_recv"] += extra_rtt is not None
            st.record(st.lan, lan_rtt)
            st.record(st.wan, wan_rtt)
            if self.extra_host:
                st.record(st.extra, extra_rtt)
            st.check_transitions(lan_rtt is not None, wan_rtt is not None,
                                 extra_rtt is not None if self.extra_host else None,
                                 self.extra_host,
                                 extra_tcp_ok=(extra_tcp_rtt is not None)
                                 if self.extra_host and self.extra_tcp_port else None)
            self._sample_throughput(st)
            self._flush_outages(st)

            # cross-check: when ICMP to WAN fails but LAN is fine, try TCP:443
            # (rate-limited) so ICMP-blocking networks don't read as fully down.
            # The result is stored in st.wan_tcp_ok and feeds the status pill.
            if wan_rtt is not None and st.wan_tcp_ok is not None:
                with st.lock:
                    st.wan_tcp_ok = None  # ICMP answers again — cross-check n/a
            if wan_rtt is None and lan_rtt is not None and self._wan_ip \
                    and time.time() - self._last_tcp_check > 60:
                self._last_tcp_check = time.time()
                tcp_ok = tcp_probe(self._wan_ip)
                with st.lock:
                    st.wan_tcp_ok = tcp_ok is not None
                if tcp_ok:
                    st.add_event(f"{self.wan_host}: ICMP failed but TCP:443 reachable "
                                 "— ICMP may be blocked/deprioritized", "warn")

            # DNS probe (every tick — a blank in the CSV then means a real failure)
            server = st.dns_server if (self.dns_server == "auto" and st.dns_server) \
                else (self.dns_server if self.dns_server != "auto" else "1.1.1.1")
            self._last_dns = dns_probe(server, self.dns_name)
            if self._last_dns is None:
                # one lost UDP packet ≠ DNS outage — retry once
                self._last_dns = dns_probe(server, self.dns_name)
            st.record(st.dns, self._last_dns)

            if self._tick % 10 == 5:  # WiFi info refresh every 10th tick
                w = query_wifi()
                st.wifi = w
                if w is None and st.wifi_available is not False:
                    st.wifi_available = False
                    if IS_WINDOWS:
                        st.add_event("WiFi details unavailable — restart as Administrator "
                                     "to enable signal/SSID (use run_admin.bat)", "warn")
                    else:
                        st.add_event("WiFi details unavailable — not supported on this "
                                     "platform", "warn")
                if w and "signal" in w:
                    sig = w["signal"]
                    self._last_signal = sig
                    st.record(st.signal, sig)
                    if sig < 40 and not st._signal_warned:
                        st._signal_warned = True
                        st.add_event(f"Weak WiFi signal ({sig}%)", "warn")
                    elif sig >= 45:
                        st._signal_warned = False

            self._tick += 1
            self._log_row(lan_rtt, wan_rtt, extra_rtt)
            elapsed = time.perf_counter() - t0
            self.stop_flag.wait(max(0.05, self.interval - elapsed))

    # ---- live throughput (interface byte counters) ----

    def _sample_throughput(self, st: State) -> None:
        """Update st.rate_down / st.rate_up (Mbps) from interface counters."""
        now = time.time()
        res = iface_counters(self._wan_ip or st.gateway)
        if res is None:
            self._tp = None
            self._last_rate = (None, None)
            st.record(st.rate_down, None)
            st.record(st.rate_up, None)
            return
        idx, inb, outb, alias = res
        prev = self._tp
        self._tp = (now, idx, inb, outb)
        down = up = None
        if prev and prev[1] == idx and inb >= prev[2] and outb >= prev[3]:
            dt = now - prev[0]
            # skip huge gaps (pause/resume) and counter resets (adapter bounce)
            if 0.05 < dt < max(5.0, self.interval * 5):
                down = (inb - prev[2]) * 8.0 / dt / 1e6
                up = (outb - prev[3]) * 8.0 / dt / 1e6
        st.record(st.rate_down, down)
        st.record(st.rate_up, up)
        self._last_rate = (down, up)
        if alias and down is not None and not self._iface_noted:
            self._iface_noted = True
            st.add_event(f"Throughput monitoring on {alias}", "info")

    # ---- outage history (outages.jsonl next to the CSVs) ----

    def _flush_outages(self, st: State) -> None:
        """Persist closed outage windows from st.closed_outages."""
        if not st.closed_outages:
            return
        try:
            with st.lock:
                items = list(st.closed_outages)
                st.closed_outages.clear()
            with open(os.path.join(self._logs_dir(), "outages.jsonl"),
                      "a", encoding="utf-8") as f:
                for kind, t0, t1 in items:
                    f.write(json.dumps({
                        "kind": kind,
                        "start": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)),
                        "start_epoch": round(t0, 3),
                        "end": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t1)),
                        "end_epoch": round(t1, 3),
                        "seconds": round(t1 - t0, 1),
                    }) + "\n")
        except Exception:
            pass  # never let logging take down collection

    def finalize_outages(self):
        """Close still-open outage spans (app exiting mid-outage) and persist."""
        st = self.state
        now = time.time()
        with st.lock:
            for kind in ("wan", "lan"):
                since = st.wan_down_since if kind == "wan" else st.lan_down_since
                if since is None:
                    continue
                spans = st.wan_outage_spans if kind == "wan" else st.lan_outage_spans
                if spans and spans[-1][1] is None:
                    spans[-1][1] = now
                if kind == "wan":
                    st.wan_down_since = None
                else:
                    st.lan_down_since = None
                st.closed_outages.append((kind, since, now))
        self._flush_outages(st)

    # ---- CSV logging (single-writer: only the collector thread touches the file) ----

    @staticmethod
    def _logs_dir() -> str:
        """Prefer a 'logs' folder next to this script; fall back to user profile.
        Never trust the CWD (can be System32 or a protected folder)."""
        candidates = [
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs"),
            os.path.join(os.path.expanduser("~"), "NetworkMonitorLogs"),
        ]
        for d in candidates:
            try:
                os.makedirs(d, exist_ok=True)
                return d
            except OSError:
                continue
        raise OSError("could not create a writable logs directory")

    # One row per probe; the trailing 'score' column is the connection score.
    LOG_HEADER = ["time_iso", "epoch", "gateway", "lan_ms", "wan_ms", "dns_ms",
                  "dns_server", "signal_pct", "extra_ms", "extra_target", "load",
                  "score", "down_mbps", "up_mbps", "extra_tcp_ms"]

    def start_logging(self, logs_dir: str | None = None) -> str | None:
        """Open today's CSV file (one per day) and begin writing one row per probe."""
        try:
            path = self._open_daily(logs_dir)
            self.log_flag.set()
            return path
        except OSError as e:
            self.state.add_event(f"Logging failed to start: {e}", "bad")
            return None

    def _open_daily(self, logs_dir: str | None = None) -> str:
        """Open netlog_YYYYMMDD.csv (appending across restarts); header only if new.
        Rolls to a _1/_2… suffix if a single day ever exceeds MAX_LOG_BYTES."""
        logs_dir = logs_dir or self._logs_dir()
        date = time.strftime("%Y%m%d")
        n = 0
        while True:
            suffix = "" if n == 0 else f"_{n}"
            path = os.path.join(logs_dir, f"netlog_{date}{suffix}.csv")
            if not (os.path.exists(path) and os.path.getsize(path) > MAX_LOG_BYTES):
                break
            n += 1
        new = not os.path.exists(path) or os.path.getsize(path) == 0
        if not new:
            self._upgrade_header(path)  # must run before the append handle opens
        f = open(path, "a", newline="", encoding="utf-8")
        if new:
            csv.writer(f).writerow(self.LOG_HEADER)
        f.flush()
        self.log_file = f
        self.log_path = path
        self._log_date = date
        return path

    def _upgrade_header(self, path: str) -> None:
        """If the file predates a schema change, rewrite its header line.

        The new column is appended at the end, so old data rows (fewer
        fields) still parse correctly — readers just see the new column
        as empty for them. Runs once per open; cheap no-op when current.
        """
        try:
            with open(path, "r", newline="", encoding="utf-8") as fh:
                first = fh.readline()
            have = next(csv.reader([first]), None)
            if have == self.LOG_HEADER or not have:
                return
            tmp = path + ".tmp"
            with open(path, "r", newline="", encoding="utf-8") as fh, \
                    open(tmp, "w", newline="", encoding="utf-8") as out:
                csv.writer(out).writerow(self.LOG_HEADER)
                out.writelines(fh.readlines()[1:])
            os.replace(tmp, path)
            self.state.add_event(f"Upgraded log header in "
                                 f"{os.path.basename(path)}: added "
                                 f"{[c for c in self.LOG_HEADER if c not in have]}")
        except Exception as e:
            self.state.add_event(f"Could not upgrade log header: {e}", "warn")

    def stop_logging(self):
        self.log_flag.clear()
        if self.log_file:
            try:
                self.log_file.close()
            except Exception:
                pass
            self.log_file = None

    @staticmethod
    def _fmt(v) -> str:
        return "" if v is None else f"{v:.1f}"

    def _log_row(self, lan_rtt, wan_rtt, extra_rtt=None):
        if not self.log_flag.is_set() or self.log_file is None:
            return
        try:
            st = self.state
            # roll to a new file at midnight (or if the day's file gets huge)
            today = time.strftime("%Y%m%d")
            self._log_rows += 1
            if today != self._log_date or (self._log_rows % 120 == 0 and
                                           os.path.getsize(self.log_path) > MAX_LOG_BYTES):
                self.log_file.close()
                self._open_daily()
                self._log_rows = 0
                st.add_event(f"Log rolled over to {os.path.basename(self.log_path)}")
            with st.lock:
                load_active = st.load_active
                score = st.last_score
            csv.writer(self.log_file).writerow([
                time.strftime("%Y-%m-%d %H:%M:%S"), f"{time.time():.3f}",
                st.gateway or "", self._fmt(lan_rtt), self._fmt(wan_rtt),
                self._fmt(self._last_dns),
                st.dns_server or "", self._fmt(self._last_signal),
                self._fmt(extra_rtt), st.extra_host or "",
                "1" if load_active else "",
                f"{score:.1f}" if score is not None else "",
                self._fmt(self._last_rate[0]), self._fmt(self._last_rate[1]),
                self._fmt(self._last_extra_tcp),
            ])
            self.log_file.flush()
        except Exception:
            pass  # never let logging take down collection


# ---------------------------------------------------------------------------
# Persisted settings (probe targets remembered across restarts)
# ---------------------------------------------------------------------------

SETTINGS_FILE = "settings.json"  # lives in the logs dir, next to the CSVs
DEFAULT_SETTINGS = {
    "wan_host": "1.1.1.1",
    "extra_host": None,       # None = no custom target
    "extra_tcp_port": 443,    # 0 = TCP cross-check off
    "dns_server": "auto",     # 'auto' = system DNS
}


def sanitize_settings(raw) -> dict:
    """Validate/coerce a settings dict; anything wrong falls back to defaults."""
    out = dict(DEFAULT_SETTINGS)
    if not isinstance(raw, dict):
        return out
    wan = raw.get("wan_host")
    if isinstance(wan, str) and wan.strip():
        out["wan_host"] = wan.strip()
    extra = raw.get("extra_host")
    if isinstance(extra, str) and extra.strip():
        out["extra_host"] = extra.strip()
    port = raw.get("extra_tcp_port")
    if isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535:
        out["extra_tcp_port"] = port
    dns = raw.get("dns_server")
    if isinstance(dns, str) and dns.strip():
        out["dns_server"] = dns.strip()
    return out


def effective_settings(cli: dict, saved: dict) -> dict:
    """Merge probe-target settings: an explicitly-given CLI flag wins, then
    the saved settings.json value, then the built-in default. cli values are
    None when the flag was omitted (argparse defaults are None for these)."""
    merged = dict(DEFAULT_SETTINGS)
    merged.update(sanitize_settings(saved))
    for key, val in cli.items():
        if key in merged and val is not None:
            merged[key] = val
    return sanitize_settings(merged)


def merge_dirty(saved: dict, dirty: dict) -> dict:
    """Overlay only the user-applied ('dirty') fields onto the saved settings.
    Keys absent from dirty are preserved from saved untouched; an empty dirty
    dict leaves saved unchanged (returned as a copy). Unknown keys (not part
    of the settings schema) are ignored."""
    merged = dict(saved)
    for key, val in (dirty or {}).items():
        if key in DEFAULT_SETTINGS:
            merged[key] = val
    return merged


def initial_dns_state(effective_dns) -> str | None:
    """Startup value for State.dns_server derived from the effective
    dns_server setting. An explicit server is used directly (mirroring the
    GUI apply path, but without emitting an event); 'auto' returns None so
    the system resolver is picked up on the first tick as before."""
    if isinstance(effective_dns, str) and effective_dns.strip() \
            and effective_dns.strip() != "auto":
        return effective_dns.strip()
    return None


def load_settings(dir_path: str | None = None) -> dict:
    """Read settings.json (from dir_path or the default logs dir).
    Missing/corrupt/unreadable file -> defaults; never raises."""
    try:
        path = os.path.join(dir_path or Collector._logs_dir(), SETTINGS_FILE)
        with open(path, "r", encoding="utf-8") as f:
            return sanitize_settings(json.load(f))
    except FileNotFoundError:
        return dict(DEFAULT_SETTINGS)
    except Exception as e:
        print(f"warning: could not read {SETTINGS_FILE}: {e}", file=sys.stderr)
        return dict(DEFAULT_SETTINGS)


def save_settings(settings: dict, dir_path: str | None = None) -> bool:
    """Atomically write sanitized settings.json (temp file + os.replace).
    Returns True on success, False on any I/O problem — never raises."""
    try:
        d = dir_path or Collector._logs_dir()
        # Unique temp file per write: concurrent instances never share (or
        # clobber) each other's staging file before the atomic replace.
        tmp = os.path.join(d, f"{SETTINGS_FILE}.{os.getpid()}.{time.time_ns()}.tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(sanitize_settings(settings), f, indent=2)
                f.write("\n")
            os.replace(tmp, os.path.join(d, SETTINGS_FILE))
        finally:
            if os.path.exists(tmp):  # failed write — clean up the temp file
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        return True
    except Exception as e:
        print(f"warning: could not save {SETTINGS_FILE}: {e}", file=sys.stderr)
        return False


# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------

BG      = "#0b0f14"
PANEL   = "#11161d"
CARD    = "#151c26"
BORDER  = "#263041"
TEXT    = "#e6edf3"
MUTED   = "#8b949e"
GREEN   = "#4ade80"
RED     = "#f87171"
YELLOW  = "#fbbf24"
BLUE    = "#60a5fa"
CYAN    = "#22d3ee"
PURPLE  = "#c084fc"
ROSE    = "#fb7185"

STATUS_STYLES = {
    "ONLINE":       (GREEN,  "● ONLINE"),
    "NO INTERNET":  (YELLOW, "● NO INTERNET"),
    "NO ROUTER":    (YELLOW, "● NO ROUTER"),
    "OFFLINE":      (RED,    "● OFFLINE"),
    "DNS PROBLEM":  (PURPLE, "● DNS PROBLEM"),  # matches the DNS graph color
    "STARTING":     (MUTED,  "● STARTING…"),
}


def status_key(lan_ok, wan_ok, wan_tcp_ok, dns_failing):
    """Decision table for the connection-status pill (shared by the GUI's
    Dashboard._update and headless mode).

    lan_ok / wan_ok are tri-state: True, False, or None (no samples yet).
    wan_tcp_ok: result of the rate-limited TCP:443 cross-check to the WAN
    host (None = unknown / not applicable). dns_failing: recent DNS probes
    all failed. The full decision table is exercised in tests_status.py.
    """
    if lan_ok is None and wan_ok is None:
        return "STARTING"
    if lan_ok and wan_ok:
        return "DNS PROBLEM" if dns_failing else "ONLINE"
    if lan_ok:
        return "NO INTERNET"
    if wan_ok:
        return "NO ROUTER"  # internet reachable, gateway not (e.g. VPN)
    return "OFFLINE"


def status_reason(key: str, wan_tcp_ok=None) -> str:
    """Short human-readable reason line shown under the status pill."""
    if key == "NO INTERNET":
        if wan_tcp_ok:
            return "router OK · WAN ICMP down · TCP 443 OK — ICMP may be blocked"
        if wan_tcp_ok is False:
            return "router OK · WAN ICMP down · TCP 443 down"
        return "router OK · WAN unreachable"
    return {
        "STARTING":     "waiting for first probe…",
        "ONLINE":       "router OK · WAN ICMP OK",
        "DNS PROBLEM":  "router OK · WAN OK but DNS failing",
        "NO ROUTER":    "WAN OK · router unreachable",
        "OFFLINE":      "router and WAN both unreachable — link down?",
    }[key]


def dns_failing(samples, n: int = 3) -> bool:
    """True when the last n DNS probes all failed (needs at least n samples
    so one lost UDP reply doesn't flap the status)."""
    samples = list(samples)  # accept any sequence (e.g. deque, which can't slice)
    return len(samples) >= n and all(s.v is None for s in samples[-n:])


def blend(c1: str, c2: str, t: float) -> str:
    """Blend two hex colors; t=0 -> c1, t=1 -> c2."""
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{int(x + (y - x) * t):02x}" for x, y in zip(a, b))


# ---------------------------------------------------------------------------
# Graph widget (custom Canvas line chart with hover tooltip)
# ---------------------------------------------------------------------------

class GraphWidget(tk.Canvas):
    def __init__(self, parent, title: str, unit: str, color: str,
                 max_points: int = 300, fixed_range: tuple | None = None,
                 bg: str = PANEL, fonts: dict | None = None,
                 empty_text: str = "waiting for data…", **kw):
        super().__init__(parent, bg=bg, highlightthickness=1,
                         highlightbackground=BORDER, **kw)
        self.title, self.unit, self.color = title, unit, color
        self.max_points = max_points
        self.fixed_range = fixed_range
        self.fonts = fonts or {}
        self.empty_text = empty_text
        self.data: list[Sample] = []
        self.overlay: list[Sample] | None = None  # 2nd series (e.g. upload)
        self.overlay_color = BLUE
        self._hover: list[int] = []
        self.bind("<Configure>", lambda e: self.redraw())
        self.bind("<Motion>", self._on_motion)
        self.bind("<Leave>", lambda e: self._clear_hover())

    def set_data(self, data: list[Sample], spans: list | None = None):
        self.data = data[-self.max_points:]
        self.spans = spans or []
        self.redraw()

    def set_overlay(self, data: list[Sample], color: str = BLUE):
        """Set a second series (index-aligned with the main data); no redraw
        here — set_data() (called right after) redraws."""
        self.overlay = data[-self.max_points:]
        self.overlay_color = color

    # ---- drawing ----

    def redraw(self):
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 80 or h < 60:
            return
        f = self.fonts
        pad_l, pad_r, pad_t, pad_b = 46 * (f.get("s", 1)), 12, 30, 20
        self._plot = (pad_l, pad_t, w - pad_r, h - pad_b)

        # frame grid
        for i in range(5):
            y = pad_t + (self._plot[3] - pad_t) * i / 4
            self.create_line(pad_l, y, self._plot[2], y, fill=BORDER)
        self.create_text(pad_l, 14, text=self.title.upper(), anchor="w",
                         fill=MUTED, font=f.get("small"))

        vals = [s.v for s in self.data if s.v is not None]
        range_vals = list(vals)
        if self.overlay:
            range_vals += [s.v for s in self.overlay if s.v is not None]
        if self.fixed_range:
            lo, hi = self.fixed_range
        elif range_vals:
            lo, hi = min(range_vals), max(range_vals)
            if hi - lo < 1e-9:
                lo, hi = lo - 1, hi + 1
            pad = (hi - lo) * 0.15
            lo, hi = max(0.0, lo - pad), hi + pad
        else:
            lo, hi = 0.0, 10.0
        self._range = (lo, hi)

        def py(v):
            return self._plot[3] - (v - lo) / (hi - lo) * (self._plot[3] - pad_t)

        self._py = py

        # y-axis labels
        for i in range(5):
            v = hi - (hi - lo) * i / 4
            y = pad_t + (self._plot[3] - pad_t) * i / 4
            self.create_text(pad_l - 6, y, text=f"{v:.0f}" if hi - lo >= 4 else f"{v:.1f}",
                             anchor="e", fill=MUTED, font=f.get("tiny"))

        # x-axis labels
        span = len(self.data)
        self.create_text(pad_l, h - 8, text=f"-{span}s" if span < 120 else f"-{span // 60}m",
                         anchor="w", fill=MUTED, font=f.get("tiny"))
        self.create_text(self._plot[2], h - 8, text="now", anchor="e",
                         fill=MUTED, font=f.get("tiny"))

        if not self.data:
            self.create_text(w / 2, (pad_t + self._plot[3]) / 2, text=self.empty_text,
                             fill=MUTED, font=f.get("small"))
            return

        n = len(self.data)
        def px(i):
            return pad_l + i / max(1, n - 1) * (self._plot[2] - pad_l)
        self._px = px

        fill_color = blend(self.color, BG, 0.82)

        # shaded bands: load-test windows (blue) and outages (red, 4-element spans)
        for span in getattr(self, "spans", []):
            t0, t1, label = span[0], span[1], span[2]
            span_color = span[3] if len(span) > 3 else BLUE
            idx = [i for i, s in enumerate(self.data)
                   if s.t >= t0 and (t1 is None or s.t <= t1)]
            if len(idx) >= 2:
                x0, x1 = px(idx[0]), px(idx[-1])
                self.create_rectangle(x0, pad_t, x1, self._plot[3],
                                      fill=blend(span_color, BG, 0.86), outline="")
                self.create_text(x0 + 4, pad_t + 8, anchor="w", text=label or "LOAD",
                                 fill=blend(span_color, TEXT, 0.55), font=f.get("tiny"))

        # contiguous segments (gaps where v is None)
        seg, segments = [], []
        for i, s in enumerate(self.data):
            if s.v is None:
                if seg:
                    segments.append(seg)
                    seg = []
            else:
                seg.append((px(i), py(s.v)))
        if seg:
            segments.append(seg)

        for pts in segments:
            if len(pts) >= 2:
                self.create_polygon(pts[0][0], self._plot[3], *sum(pts, ()),
                                    pts[-1][0], self._plot[3],
                                    fill=fill_color, outline="")
                coords = [c for p in pts for c in p]
                self.create_line(*coords, fill=self.color, width=2, joinstyle="round")
            else:  # single isolated sample — draw a dot
                x, y = pts[0]
                self.create_oval(x - 2, y - 2, x + 2, y + 2,
                                 fill=self.color, outline="")

        # overlay series (e.g. upload on the throughput graph) — plain line
        if self.overlay:
            oseg, osegments = [], []
            for i, s in enumerate(self.overlay):
                if s.v is None:
                    if oseg:
                        osegments.append(oseg)
                        oseg = []
                else:
                    oseg.append((px(i), py(s.v)))
            if oseg:
                osegments.append(oseg)
            for pts in osegments:
                if len(pts) >= 2:
                    self.create_line(*[c for p in pts for c in p], fill=self.overlay_color,
                                     width=2, joinstyle="round")
                else:  # single isolated sample — draw a dot
                    x, y = pts[0]
                    self.create_oval(x - 2, y - 2, x + 2, y + 2,
                                     fill=self.overlay_color, outline="")

        # loss markers (red ticks along the bottom)
        for i, s in enumerate(self.data):
            if s.v is None:
                x = px(i)
                self.create_line(x, self._plot[3] - 6, x, self._plot[3] - 1, fill=RED, width=2)

        if not vals:
            self.create_text((pad_l + self._plot[2]) / 2, (pad_t + self._plot[3]) / 2,
                             text="no successful samples", fill=MUTED, font=f.get("small"))

        # average (dashed)
        if vals:
            avg = statistics.fmean(vals)
            self.create_line(pad_l, py(avg), self._plot[2], py(avg),
                             fill=blend(self.color, TEXT, 0.5), dash=(4, 4))
            self.create_text(self._plot[2] - 4, py(avg) - 8, anchor="e",
                             text=f"avg {avg:.1f}", fill=blend(self.color, TEXT, 0.6),
                             font=f.get("tiny"))

        # current value, top-right (overlay value sits to its left)
        last = next((s.v for s in reversed(self.data) if s.v is not None), None)
        if last is not None:
            text = f"{last:.1f} {self.unit}"
            x = self._plot[2]
            if self.overlay:
                olast = next((s.v for s in reversed(self.overlay) if s.v is not None), None)
                if olast is not None:
                    otext = f"{olast:.1f} {self.unit}"
                    m = self.fonts.get("value")
                    off = m.measure(text) + 14 if m else 90
                    self.create_text(x - off, 14, anchor="e", text=otext,
                                     fill=self.overlay_color, font=f.get("value"))
            self.create_text(x, 14, anchor="e", text=text, fill=self.color, font=f.get("value"))

    # ---- hover ----

    def _clear_hover(self):
        for i in self._hover:
            self.delete(i)
        self._hover = []

    def _on_motion(self, e):
        self._clear_hover()
        if not self.data or not hasattr(self, "_px") or not hasattr(self, "_py"):
            return
        n = len(self.data)
        i = round((e.x - self._plot[0]) / max(1e-9, self._plot[2] - self._plot[0]) * (n - 1))
        i = max(0, min(n - 1, i))
        s = self.data[i]
        x = self._px(i)
        if s.v is None:
            label = "timeout"
            y = self._plot[3] - 10
        else:
            label = f"{s.v:.1f} {self.unit}"
            y = self._py(s.v)
        self._hover.append(self.create_oval(x - 3, y - 3, x + 3, y + 3,
                                            fill=self.color, outline=TEXT, width=1))
        tx = min(x + 10, self._plot[2] - 110)
        self._hover.append(self.create_rectangle(tx, y - 22, tx + 104, y - 6,
                                                 fill=BG, outline=BORDER))
        self._hover.append(self.create_text(tx + 52, y - 14, text=label,
                                            fill=TEXT, font=self.fonts.get("tiny")))


# ---------------------------------------------------------------------------
# Dashboard GUI
# ---------------------------------------------------------------------------

class Dashboard(tk.Tk):
    def __init__(self, state: State, collector: Collector):
        self._dpi_ready = False
        try:  # must happen before the Tk window is created
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
            self._dpi_ready = True
        except Exception:
            pass
        super().__init__()
        self.state, self.collector = state, collector
        self._dirty_settings = {}  # fields applied in this session, not yet saved
        self.title("Network Monitor")
        self.configure(bg=BG)
        self.geometry("1280x820")
        self.minsize(1000, 640)

        try:
            self._scale = (ctypes.windll.user32.GetDpiForSystem() / 96.0
                           if self._dpi_ready else 1.0)
        except Exception:
            self._scale = 1.0
        s = self._scale

        self.fonts = {
            "s": s,
            "title":  tkfont.Font(family="Segoe UI", size=-int(13 * s), weight="bold"),
            "card":   tkfont.Font(family="Segoe UI", size=-int(11 * s)),
            "value":  tkfont.Font(family="Consolas", size=-int(12 * s)),
            "big":    tkfont.Font(family="Segoe UI", size=-int(22 * s), weight="bold"),
            "small":  tkfont.Font(family="Segoe UI", size=-int(10 * s)),
            "tiny":   tkfont.Font(family="Segoe UI", size=-int(9 * s)),
            "sub":    tkfont.Font(family="Consolas", size=-int(9 * s)),
        }

        self._build_header()
        self._build_targets()
        self._build_cards()
        self._build_graphs()
        self._build_log()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(500, self._refresh)

    # ---- header ----

    def _build_header(self):
        bar = tk.Frame(self, bg=PANEL, pady=10, padx=14)
        bar.grid(row=0, column=0, sticky="ew")
        self.grid_columnconfigure(0, weight=1)

        tk.Label(bar, text="NETWORK MONITOR", bg=PANEL, fg=TEXT,
                 font=self.fonts["title"]).pack(side="left")

        pillbox = tk.Frame(bar, bg=PANEL)
        pillbox.pack(side="left", padx=18)
        self.status_lbl = tk.Label(pillbox, text=STATUS_STYLES["STARTING"][1], bg=PANEL,
                                   fg=MUTED, font=self.fonts["title"])
        self.status_lbl.pack(side="top", anchor="w")
        self.status_reason_lbl = tk.Label(pillbox, text="", bg=PANEL, fg=MUTED,
                                          font=self.fonts["tiny"])
        self.status_reason_lbl.pack(side="top", anchor="w")

        self.wifi_lbl = tk.Label(bar, text="", bg=PANEL, fg=MUTED, font=self.fonts["tiny"],
                                 justify="right")
        self.wifi_lbl.pack(side="right")
        self.clock_lbl = tk.Label(bar, text="", bg=PANEL, fg=TEXT, font=self.fonts["small"])
        self.clock_lbl.pack(side="right", padx=(0, 20))

        sep = tk.Frame(self, bg=BORDER, height=1)
        sep.grid(row=1, column=0, sticky="ew")

    # ---- target editor ----

    def _build_targets(self):
        bar = tk.Frame(self, bg=PANEL, pady=6, padx=14)
        bar.grid(row=2, column=0, sticky="ew")

        def mk(label, initial, on_apply, width=20):
            tk.Label(bar, text=label, bg=PANEL, fg=MUTED,
                     font=self.fonts["small"]).pack(side="left", padx=(0, 6))
            var = tk.StringVar(value=initial or "")
            ent = tk.Entry(bar, textvariable=var, bg=CARD, fg=TEXT,
                           insertbackground=TEXT, relief="flat",
                           font=self.fonts["sub"], width=width)
            ent.pack(side="left", padx=(0, 18))
            ent.bind("<Return>", lambda e: on_apply())
            return var

        self.wan_var = mk("WAN TARGET", self.collector.wan_host, self._apply_targets)
        self.extra_var = mk("CUSTOM TARGET", self.collector.extra_host, self._apply_targets)
        self.extra_tcp_var = mk("TCP CHECK",
                                str(self.collector.extra_tcp_port)
                                if self.collector.extra_tcp_port else "",
                                self._apply_extra_tcp, width=6)
        self.dns_var = mk("DNS TARGET", self.collector.dns_server, self._apply_dns)
        tk.Label(bar, text="IP or hostname · port 0 = TCP check off · press Enter to apply",
                 bg=PANEL, fg=MUTED, font=self.fonts["tiny"]).pack(side="left")

    def _apply_targets(self):
        if not self.collector.set_targets(self.wan_var.get(),
                                          self.extra_var.get().strip() or None):
            self.state.add_event("WAN target cannot be empty", "warn")
            return
        self._dirty_settings["wan_host"] = self.collector.wan_host
        self._dirty_settings["extra_host"] = self.collector.extra_host
        self._persist_settings()

    def _apply_extra_tcp(self):
        raw = (self.extra_tcp_var.get() or "").strip()
        if raw == "":
            port = 0
        else:
            try:
                port = int(raw)
            except ValueError:
                self.state.add_event("TCP check port must be a number (0 = off)",
                                     "warn")
                return
        if not self.collector.set_extra_tcp_port(port):
            self.state.add_event("TCP check port must be 0–65535", "warn")
            return
        self.extra_tcp_var.set(str(port) if port else "")
        self._dirty_settings["extra_tcp_port"] = self.collector.extra_tcp_port
        self._persist_settings()

    def _apply_dns(self):
        self.collector.set_dns(self.dns_var.get())
        self._dirty_settings["dns_server"] = self.collector.dns_server
        self._persist_settings()

    def _persist_settings(self):
        """Write the user-applied probe targets to settings.json (best effort;
        failures surface in the event log, never as a crash). Only fields the
        user applied in THIS session are persisted: they are merged over the
        current settings.json so a second instance's newer save (or CLI-level
        changes) is not clobbered. Nothing applied -> nothing written."""
        if not self._dirty_settings:
            return
        dirty, self._dirty_settings = self._dirty_settings, {}
        merged = merge_dirty(load_settings(), dirty)
        if not save_settings(merged):
            self._dirty_settings.update(dirty)  # retry on the next close/apply
            self.state.add_event("Could not save settings.json", "warn")

    # ---- stat cards ----

    def _card(self, parent, col, title, color):
        card = tk.Frame(parent, bg=CARD, highlightthickness=1,
                        highlightbackground=BORDER, padx=12, pady=8)
        parent.grid_columnconfigure(col, weight=1, uniform="c")
        lbl = tk.Label(card, text=title, bg=CARD, fg=MUTED, font=self.fonts["card"])
        lbl.pack(anchor="w", fill="x")
        val = tk.Label(card, text="—", bg=CARD, fg=color, font=self.fonts["big"])
        val.pack(anchor="w", fill="x")
        sub = tk.Label(card, text="", bg=CARD, fg=MUTED, font=self.fonts["sub"])
        sub.pack(anchor="w", fill="x")
        card.grid(row=0, column=col, sticky="nsew", padx=4, pady=4)
        return val, sub

    def _build_cards(self):
        row = tk.Frame(self, bg=BG)
        row.grid(row=3, column=0, sticky="ew", padx=8, pady=(8, 0))
        self.cards = {}
        for col, (key, title, color) in enumerate([
                ("lan", "LAN LATENCY", CYAN), ("wan", "WAN LATENCY", GREEN),
                ("jitter", "JITTER", YELLOW), ("loss", "PACKET LOSS", RED),
                ("score", "CONNECTION SCORE", ROSE), ("signal", "WIFI SIGNAL", BLUE),
                ("dns", "DNS LATENCY", PURPLE)]):
            self.cards[key] = self._card(row, col, title, color)
        self.cards["signal"][0].config(fg=BLUE)
        self.cards["loss"][0].config(fg=GREEN)
        self.cards["score"][0].config(fg=ROSE)

    # ---- graphs + log ----

    def _build_graphs(self):
        body = tk.Frame(self, bg=BG)
        body.grid(row=4, column=0, sticky="nsew", padx=8, pady=8)
        self.grid_rowconfigure(4, weight=1)
        for c in range(3):
            body.grid_columnconfigure(c, weight=1, uniform="g")
        body.grid_rowconfigure(0, weight=3, uniform="gh")
        body.grid_rowconfigure(1, weight=2, uniform="gh")
        body.grid_rowconfigure(2, weight=2, uniform="gh")

        self.g_wan = GraphWidget(body, "Internet latency (WAN)", "ms", GREEN,
                                 fonts=self.fonts, bg=CARD)
        self.g_extra = GraphWidget(body, "Custom target latency", "ms", ROSE,
                                   fonts=self.fonts, bg=CARD,
                                   empty_text="not configured — set Custom target")
        self.g_lan = GraphWidget(body, "Router latency (LAN)", "ms", CYAN,
                                 fonts=self.fonts, bg=CARD)
        self.g_wan.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        self.g_extra.grid(row=0, column=1, sticky="nsew", padx=4, pady=4)
        self.g_lan.grid(row=0, column=2, sticky="nsew", padx=4, pady=4)

        self.g_jitter = GraphWidget(body, "Jitter", "ms", YELLOW, fonts=self.fonts, bg=CARD)
        self.g_signal = GraphWidget(body, "WiFi signal", "%", BLUE,
                                    fixed_range=(0, 100), fonts=self.fonts, bg=CARD)
        self.g_dns = GraphWidget(body, "DNS latency", "ms", PURPLE, fonts=self.fonts, bg=CARD)
        self.g_jitter.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self.g_signal.grid(row=1, column=1, sticky="nsew", padx=4, pady=4)
        self.g_dns.grid(row=1, column=2, sticky="nsew", padx=4, pady=4)

        self.g_rate = GraphWidget(body, "Throughput (green down · blue up)", "Mbps", GREEN,
                                  fonts=self.fonts, bg=CARD)
        self.g_rate.grid(row=2, column=0, columnspan=3, sticky="nsew", padx=4, pady=4)

    def _build_log(self):
        bar = tk.Frame(self, bg=PANEL)
        bar.grid(row=5, column=0, sticky="ew", padx=8, pady=(0, 8))
        tk.Label(bar, text="EVENT LOG", bg=PANEL, fg=MUTED,
                 font=self.fonts["card"]).pack(side="left")
        self.pause_btn = tk.Button(bar, text="Pause", command=self._toggle_pause, bg=CARD,
                                   fg=TEXT, activebackground=BORDER, activeforeground=TEXT,
                                   relief="flat", font=self.fonts["small"], padx=12)
        self.pause_btn.pack(side="right", padx=4)
        tk.Button(bar, text="Load test", command=self._open_load_dialog, bg=CARD,
                  fg=TEXT, activebackground=BORDER, activeforeground=TEXT,
                  relief="flat", font=self.fonts["small"], padx=12).pack(side="right")
        tk.Button(bar, text="MTU probe", command=self._run_mtu_probe, bg=CARD,
                  fg=TEXT, activebackground=BORDER, activeforeground=TEXT,
                  relief="flat", font=self.fonts["small"], padx=12).pack(side="right")
        tk.Button(bar, text="Outages", command=self._open_outage_dialog, bg=CARD,
                  fg=TEXT, activebackground=BORDER, activeforeground=TEXT,
                  relief="flat", font=self.fonts["small"], padx=12).pack(side="right")
        tk.Button(bar, text="Reset stats", command=self._reset_stats, bg=CARD, fg=TEXT,
                  activebackground=BORDER, activeforeground=TEXT, relief="flat",
                  font=self.fonts["small"], padx=12).pack(side="right")
        self._paused = False
        logging_on = self.collector.log_flag.is_set()
        self.log_btn = tk.Button(bar, text="Logging: ON" if logging_on else "Logging: OFF",
                                 command=self._toggle_logging,
                                 bg=CARD, fg=GREEN if logging_on else MUTED,
                                 activebackground=BORDER,
                                 activeforeground=TEXT, relief="flat",
                                 font=self.fonts["small"], padx=12)
        self.log_btn.pack(side="right", padx=(0, 12))

        self.log = tk.Text(self, bg=PANEL, fg=TEXT, height=7, relief="flat",
                           font=self.fonts["sub"], state="disabled", padx=10, pady=6)
        self.log.grid(row=6, column=0, sticky="ew", padx=8, pady=(0, 10))
        for tag, color in (("good", GREEN), ("bad", RED), ("warn", YELLOW), ("info", MUTED)):
            self.log.tag_configure(tag, foreground=color)

    # ---- actions ----

    def _toggle_logging(self):
        if not self.collector.log_flag.is_set():
            path = self.collector.start_logging()
            if path:
                self.log_btn.config(text="Logging: ON", fg=GREEN)
                self.state.add_event(f"Logging to {path}", "good")
        else:
            self.collector.stop_logging()
            self.log_btn.config(text="Logging: OFF", fg=MUTED)
            self.state.add_event("Logging stopped", "warn")

    def _toggle_pause(self):
        self._paused = not self._paused
        if self._paused:
            self.collector.stop_flag.set()
            self.pause_btn.config(text="Resume")
            self.state.add_event("Monitoring paused", "warn")
        else:
            self.collector.stop_flag.clear()
            threading.Thread(target=self.collector.run, daemon=True).start()
            self.pause_btn.config(text="Pause")
            self.state.add_event("Monitoring resumed", "good")

    def _reset_stats(self):
        with self.state.lock:
            self.state.counts = {"wan_sent": 0, "wan_recv": 0, "lan_sent": 0,
                                 "lan_recv": 0, "extra_sent": 0, "extra_recv": 0}
            self.state.start_time = time.time()
        self.state.add_event("Statistics reset")

    def _run_mtu_probe(self):
        """DF-ping the gateway + WAN target in a worker thread, show path MTU."""
        self.state.add_event("MTU probe started (gateway + WAN target)…")

        def work():
            targets = []
            if self.state.gateway:
                targets.append(("Gateway", self.state.gateway))
            wan_ip = self.collector._wan_ip or resolve_host(self.collector.wan_host)
            if wan_ip:
                targets.append((f"WAN ({self.collector.wan_host})", wan_ip))
            results = [(lab, ip, mtu_probe(ip)) for lab, ip in targets]

            def fmt(label, ip, r):
                if not r.get("reachable"):
                    return f"{label} {ip}\n  no reply — host unreachable"
                mtu, exact = r["mtu"], r.get("exact")
                lines = [f"{label} {ip}",
                         f"  path MTU: {mtu} bytes ({mtu - 28} byte payload)"
                         + ("" if exact else " or higher")]
                if r.get("too_big"):
                    lines.append("  PMTUD: working — router returned 'fragmentation needed'")
                elif r.get("timeout") and exact and mtu < 1500:
                    lines.append("  PMTUD: WARNING — oversized packets silently dropped "
                                 "(classic PMTUD blackhole; large transfers may stall)")
                return "\n".join(lines)

            text = "\n\n".join(fmt(*t) for t in results) if results else \
                "No targets available (no gateway, WAN unresolved)."
            summary = " · ".join(
                f"{lab} {r['mtu']}" if r.get("reachable") else f"{lab} unreachable"
                for lab, _ip, r in results)

            def done():
                self.state.add_event(f"MTU probe: {summary}",
                                     "info" if results else "warn")
                messagebox.showinfo("MTU / path-MTU probe", text, parent=self)
            self.after(0, done)

        threading.Thread(target=work, daemon=True).start()

    # ---- load test ----

    def _open_outage_dialog(self):
        f = self.fonts
        dlg = tk.Toplevel(self)
        dlg.title("Outage history & uptime")
        dlg.configure(bg=PANEL, padx=14, pady=10)
        dlg.transient(self)

        def dur(sec):
            sec = int(round(sec))
            h, rem = divmod(sec, 3600)
            m, s = divmod(rem, 60)
            if h:
                return f"{h}h {m}m"
            if m:
                return f"{m}m {s}s"
            return f"{s}s"

        rows = []
        try:
            path = os.path.join(self.collector._logs_dir(), "outages.jsonl")
            with open(path, encoding="utf-8") as fh:
                for ln in fh:
                    ln = ln.strip()
                    if ln:
                        try:
                            rows.append(json.loads(ln))
                        except ValueError:
                            pass
        except Exception:
            pass
        now = time.time()

        def uptime(window_s, kind):
            """(uptime %, outage count, longest outage) over the last window_s."""
            lo = now - window_s
            down, n, longest = 0.0, 0, 0.0
            for r in rows:
                if r.get("kind") != kind:
                    continue
                a = max(r.get("start_epoch", 0), lo)
                b = min(r.get("end_epoch", 0), now)
                if b <= a:
                    continue
                n += 1
                down += b - a
                longest = max(longest, b - a)
            return max(0.0, 100.0 * (1.0 - down / window_s)), n, longest

        txt = tk.Text(dlg, bg=CARD, fg=TEXT, relief="flat", font=f["sub"],
                      width=78, height=20, padx=10, pady=8)
        txt.pack(fill="both", expand=True)
        for tag, color in (("good", GREEN), ("bad", RED), ("muted", MUTED),
                           ("head", CYAN), ("warn", YELLOW)):
            txt.tag_configure(tag, foreground=color)

        txt.insert("end", "UPTIME\n", "head")
        for kind, label in (("wan", "Internet"), ("lan", "Router")):
            for w, wl in ((86400, "24h"), (7 * 86400, "7d")):
                pct, n, longest = uptime(w, kind)
                tag = "good" if pct >= 99.5 else ("warn" if pct >= 97 else "bad")
                out = f"{n} outage{'s' if n != 1 else ''}"
                if n:
                    out += f", longest {dur(longest)}"
                txt.insert("end", f"{label:8}")
                txt.insert("end", f"{wl} {pct:.2f}%", tag)
                txt.insert("end", f"  ({out})" + ("   " if wl == "24h" else "") + "\n")
        with self.state.lock:
            c = dict(self.state.counts)
        sent, recv = c["wan_sent"], c["wan_recv"]
        pct = 100.0 * recv / sent if sent else 100.0
        txt.insert("end", f"Session  ")
        txt.insert("end", f"{pct:.1f}% up", "good" if pct >= 99.0 else "warn")
        txt.insert("end", f"  ({recv:,} of {sent:,} WAN probes answered)\n")

        txt.insert("end", "\nRECENT OUTAGES\n", "head")
        recent = [r for r in rows if r.get("end_epoch", 0) >= now - 30 * 86400]
        recent.sort(key=lambda r: r.get("start_epoch", 0), reverse=True)
        if not recent:
            txt.insert("end", "no outages recorded — all clear\n", "muted")
        else:
            for r in recent[:20]:
                txt.insert("end", f"{r.get('start', '?')}  →  {r.get('end', '?')}"
                           f"   {dur(r.get('seconds', 0)):>8}   "
                           f"{'internet' if r.get('kind') == 'wan' else 'router'}\n",
                           "bad" if r.get("kind") == "wan" else "warn")
        txt.config(state="disabled")

    def _open_load_dialog(self):
        f = self.fonts
        dlg = tk.Toplevel(self)
        dlg.title("Load test")
        dlg.configure(bg=PANEL, padx=14, pady=10)
        dlg.transient(self)
        dlg.grab_set()

        mode = tk.StringVar(value="tcp")
        target = tk.StringVar(value="wan")
        direction = tk.StringVar(value="both")
        seconds = tk.StringVar(value="15")
        streams = tk.StringVar(value="4")
        mbps = tk.StringVar(value="0")
        udp_host = tk.StringVar(value="")
        udp_port = tk.StringVar(value="9")

        def lab(parent, text):
            tk.Label(parent, text=text, bg=PANEL, fg=MUTED,
                     font=f["small"]).pack(side="left")

        def ent(parent, var, w=8):
            tk.Entry(parent, textvariable=var, bg=CARD, fg=TEXT, insertbackground=TEXT,
                     relief="flat", font=f["sub"], width=w).pack(side="left", padx=6)

        def radio(parent, var, val, text):
            tk.Radiobutton(parent, text=text, variable=var, value=val, bg=PANEL, fg=TEXT,
                           selectcolor=CARD, activebackground=PANEL, font=f["small"],
                           activeforeground=TEXT, relief="flat").pack(side="left")

        r1 = tk.Frame(dlg, bg=PANEL); r1.pack(anchor="w", pady=2)
        lab(r1, "MODE   ")
        radio(r1, mode, "tcp", "TCP peer (mini-iperf)    ")
        radio(r1, mode, "udp", "Rude UDP blast")
        r2 = tk.Frame(dlg, bg=PANEL); r2.pack(anchor="w", pady=2)
        lab(r2, "TARGET   ")
        radio(r2, target, "gateway", "Gateway    ")
        radio(r2, target, "wan", "WAN    ")
        radio(r2, target, "custom", "Custom")
        r3 = tk.Frame(dlg, bg=PANEL); r3.pack(anchor="w", pady=2)
        lab(r3, "UDP TARGET   ")
        ent(r3, udp_host, 16)
        lab(r3, "  port ")
        ent(r3, udp_port, 6)
        r4 = tk.Frame(dlg, bg=PANEL); r4.pack(anchor="w", pady=2)
        lab(r4, "DIRECTION   ")
        radio(r4, direction, "down", "Download    ")
        radio(r4, direction, "up", "Upload    ")
        radio(r4, direction, "both", "Both")
        r5 = tk.Frame(dlg, bg=PANEL); r5.pack(anchor="w", pady=2)
        lab(r5, "SECONDS ")
        ent(r5, seconds)
        lab(r5, "   STREAMS ")
        ent(r5, streams)
        lab(r5, "   RATE CAP Mbps (0 = flat out) ")
        ent(r5, mbps, 10)

        # center the dialog on the app window (needs final size first)
        dlg.update_idletasks()
        dw, dh = dlg.winfo_width(), dlg.winfo_height()
        dlg.geometry(f"+{self.winfo_x() + (self.winfo_width() - dw) // 2}"
                     f"+{self.winfo_y() + (self.winfo_height() - dh) // 2}")

        btns = tk.Frame(dlg, bg=PANEL)
        btns.pack(anchor="e", pady=(10, 0))

        def run():
            try:
                params = {
                    "mode": mode.get(), "target": target.get(), "dir": direction.get(),
                    "seconds": min(MAX_LOAD_SECONDS, max(1.0, float(seconds.get()))),
                    "streams": max(1, min(64, int(streams.get()))),
                    "mbps": max(0.0, float(mbps.get())),
                    "udp_host": udp_host.get().strip(),
                    "udp_port": max(1, min(65535, int(udp_port.get()))),
                }
            except ValueError:
                self.state.add_event("Load test: invalid parameters", "warn")
                return
            dlg.destroy()
            threading.Thread(target=self._run_load_test, args=(params,),
                             daemon=True).start()

        tk.Button(btns, text="Run", command=run, bg=CARD, fg=GREEN,
                  activebackground=BORDER, activeforeground=TEXT, relief="flat",
                  font=f["small"], padx=14).pack(side="left", padx=4)
        tk.Button(btns, text="Cancel", command=dlg.destroy, bg=CARD, fg=TEXT,
                  activebackground=BORDER, activeforeground=TEXT, relief="flat",
                  font=f["small"], padx=14).pack(side="left")

    def _run_load_test(self, p: dict):
        st = self.state
        col = self.collector
        if p["mode"] == "udp":
            if not p["udp_host"]:
                st.add_event("Load test: UDP target host required", "warn")
                return
            host, label = p["udp_host"], f"UDP {p['udp_host']}:{p['udp_port']}"
        else:
            if p["target"] == "gateway":
                host, label = st.gateway, "gateway"
            elif p["target"] == "wan":
                host, label = col._wan_ip or col.wan_host, f"WAN {col.wan_host}"
            elif col.extra_host:
                host, label = col.extra_host, f"custom {col.extra_host}"
            else:
                host, label = None, None
            if not host:
                st.add_event("Load test: target unavailable (set it in the top bar)", "warn")
                return
        t0 = time.time()
        with st.lock:
            st.load_active = True
            st.load_spans.append([t0, None, "LOAD"])
        st.add_event(f"Load test started — {label}, {p['seconds']:.0f}s", "warn")
        try:
            if p["mode"] == "udp":
                got = udp_blast(host, p["udp_port"], p["seconds"], p["mbps"] or 20.0)
                res_txt = f"rude UDP → {label}: {got:.0f} Mbps" if got else "rude UDP failed"
            else:
                res = tcp_load_client(host, seconds=p["seconds"], streams=p["streams"],
                                      direction=p["dir"], mbps=p["mbps"])
                parts = [f"{d} {res[d]:.0f} Mbps" for d in ("down", "up")
                         if res.get(d) is not None]
                res_txt = (f"TCP peer {label}: " + ", ".join(parts)) if parts \
                    else "TCP peer: no data"
        finally:
            t1 = time.time()
            with st.lock:
                st.load_active = False
                for sp in st.load_spans:
                    if sp[1] is None:
                        sp[1] = t1
        st.add_event(res_txt, "good")
        # bufferbloat: idle-vs-loaded mean latency on every probe path
        with st.lock:
            rows = []
            for name, deq in (("LAN", st.lan), ("WAN", st.wan), ("DNS", st.dns),
                              ("CUSTOM", st.extra)):
                bb = bufferbloat(list(deq), t0, t1)
                if bb and bb[1] is not None:
                    rows.append(f"{name} {bb[0]:.0f}→{bb[1]:.0f} ms" if bb[0] is not None
                                else f"{name} →{bb[1]:.0f} ms (no idle baseline)")
        if rows:
            st.add_event("Latency under load (idle→loaded): " + "  ·  ".join(rows), "warn")

    # ---- refresh loop ----

    def _refresh(self):
        try:
            self._update()
        finally:
            self.after(1000, self._refresh)

    def _update(self):
        st = self.state
        self.clock_lbl.config(text=time.strftime("%H:%M:%S"))

        with st.lock:
            lan, wan, dns, sig, extra = (list(st.lan), list(st.wan), list(st.dns),
                                         list(st.signal), list(st.extra))
            spans = list(st.load_spans)
            wan_out = [[t0, t1, "OUTAGE", RED] for t0, t1 in st.wan_outage_spans]
            lan_out = [[t0, t1, "OUTAGE", RED] for t0, t1 in st.lan_outage_spans]
            rate_down, rate_up = list(st.rate_down), list(st.rate_up)
            counts = dict(st.counts)
            wifi, wifi_avail = st.wifi, st.wifi_available
            events = list(st.events)

        # --- stats ---
        def present(series):
            return [s.v for s in series if s.v is not None]

        lan_v, wan_v, dns_v = present(lan), present(wan), present(dns)

        jitter = None
        wan_present = [s.v for s in wan if s.v is not None]
        if len(wan_present) >= 2:
            jitter = statistics.fmean(
                [abs(b - a) for a, b in zip(wan_present, wan_present[1:])])

        loss_pct = 100.0 * (counts["wan_sent"] - counts["wan_recv"]) / counts["wan_sent"] \
            if counts["wan_sent"] else 0.0

        def set_card(key, val, sub, color=None):
            v, s = self.cards[key]
            v.config(text=val)
            s.config(text=sub)
            if color:
                v.config(fg=color)

        def pct_sub(vals):
            return f"p50 {pctl(vals, .5):.0f} · p95 {pctl(vals, .95):.0f} · p99 {pctl(vals, .99):.0f} ms"

        set_card("lan", f"{lan_v[-1]:.1f} ms" if lan_v else "—",
                 pct_sub(lan_v) if lan_v else "no reply",
                 color=None if lan_v else RED)
        set_card("wan", f"{wan_v[-1]:.1f} ms" if wan_v else "—",
                 pct_sub(wan_v) if wan_v else "no reply")
        set_card("jitter", f"{jitter:.1f} ms" if jitter is not None else "—",
                 "mean |Δ| consecutive")
        loss_color = GREEN if loss_pct < 2 else (YELLOW if loss_pct < 10 else RED)
        set_card("loss", f"{loss_pct:.1f} %",
                 f"{counts['wan_sent'] - counts['wan_recv']} of {counts['wan_sent']} lost",
                 color=loss_color)

        # --- connection score: 0-100 blend of latency, jitter, loss ---
        if wan_v:
            score, s_lat, s_jit, s_los = connection_score(
                pctl(wan_v, .5), jitter if jitter is not None else 0.0, loss_pct)
            st.last_score = score
            letter, scolor = score_grade(score)
            set_card("score", f"{score:.0f}",
                     f"{letter} · lat {s_lat:.0f} jit {s_jit:.0f} loss {s_los:.0f}",
                     color=scolor)
        else:
            st.last_score = None
            set_card("score", "0", "offline", color=RED)

        if sig and sig[-1].v is not None:
            wifi_sub = (wifi.get("channel") or wifi.get("band") or "") if wifi else ""
            set_card("signal", f"{sig[-1].v:.0f} %", wifi_sub or "signal quality", color=BLUE)
        else:
            set_card("signal", "—",
                     "needs admin rights" if wifi_avail is False and IS_WINDOWS
                     else ("unavailable on this platform" if wifi_avail is False else "no data"))
        self.g_signal.empty_text = (
            "run as Administrator for WiFi data" if (wifi_avail is False and IS_WINDOWS)
            else ("not available on this platform" if wifi_avail is False
                  else "waiting for data…"))

        shown_dns = st.dns_server if self.collector.dns_server == "auto" else self.collector.dns_server
        set_card("dns", f"{dns_v[-1]:.1f} ms" if dns_v else "—",
                 f"server {shown_dns or '…'}")

        # --- status pill ---
        lan_ok = None if not lan else lan[-1].v is not None
        wan_ok = None if not wan else wan[-1].v is not None
        with st.lock:
            wan_tcp_ok = st.wan_tcp_ok
        key = status_key(lan_ok, wan_ok, wan_tcp_ok, dns_failing(dns))
        color, label = STATUS_STYLES[key]
        self.status_lbl.config(text=label, fg=color)
        self.status_reason_lbl.config(text=status_reason(key, wan_tcp_ok), fg=MUTED)

        # --- wifi header ---
        if wifi:
            parts = []
            if "ssid" in wifi:
                parts.append(wifi["ssid"])
            if "signal" in wifi:
                parts.append(f"{wifi['signal']}%")
            if "band" in wifi:
                parts.append(wifi["band"])
            if "rx" in wifi:
                parts.append(wifi["rx"])
            self.wifi_lbl.config(text="  ·  ".join(parts))
        else:
            self.wifi_lbl.config(text="WiFi details unavailable" if wifi_avail else "")

        # --- graphs ---
        window = st.window
        self.g_wan.set_data(wan[-window:], spans + wan_out)
        self.g_lan.set_data(lan[-window:], spans + lan_out)
        self.g_dns.set_data(dns[-window:], spans + wan_out)
        self.g_extra.set_data(extra[-window:], spans + wan_out)
        # jitter series: |Δ| between consecutive present samples
        js = []
        prev_t = prev_v = None
        for s in wan:
            if s.v is None:
                js.append(Sample(s.t, None))
                prev_t = prev_v = None
            elif prev_v is not None:
                js.append(Sample(s.t, abs(s.v - prev_v)))
                prev_t, prev_v = s.t, s.v
            else:
                js.append(Sample(s.t, None))
                prev_t, prev_v = s.t, s.v
        self.g_jitter.set_data(js[-window:], spans)
        self.g_signal.set_data(sig[-window:])
        self.g_rate.set_overlay(rate_up[-window:], BLUE)
        self.g_rate.set_data(rate_down[-window:])

        # --- event log ---
        if len(events) != getattr(self, "_log_len", -1):
            self._log_len = len(events)
            self.log.config(state="normal")
            self.log.delete("1.0", "end")
            for e in reversed(list(events)[-50:]):
                msg, kind = e.v
                self.log.insert("end", f"{e.t}  ", "info")
                self.log.insert("end", msg + "\n", kind)
            self.log.config(state="disabled")

    def _on_close(self):
        self._persist_settings()
        self.collector.stop_flag.set()
        self.collector.stop_logging()
        self.collector.finalize_outages()
        self.destroy()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def cli_mtu_probe(host: str, timeout_ms: int = 1000) -> None:
    """CLI path-MTU probe; prints results (only runs outside the GUI)."""
    ip = resolve_host(host)
    if not ip:
        print(f"cannot resolve {host!r}")
        return
    r = mtu_probe(ip)
    print(f"path-MTU probe to {host} ({ip}):")
    if not r.get("reachable"):
        print("  no reply — host unreachable")
        return
    mtu, exact = r["mtu"], r.get("exact")
    print(f"  path MTU: {mtu} bytes ({mtu - 28} byte payload)"
          + ("" if exact else " or higher"))
    if r.get("too_big"):
        print("  PMTUD: working — router returned 'fragmentation needed'")
    elif r.get("timeout") and exact and mtu < 1500:
        print("  PMTUD: WARNING — oversized packets silently dropped "
              "(classic PMTUD blackhole; large transfers may stall)")
    else:
        print("  PMTUD: no problems detected")


def headless(state: State, collector: Collector, seconds: float = 5.0):
    collector.start()
    if seconds > 0:
        time.sleep(seconds)
    else:
        print("Headless mode: probing until Ctrl+C …")
        try:
            while not collector.stop_flag.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            collector.stop_flag.set()
            collector.stop_logging()
            collector.finalize_outages()
    series = [("LAN", state.lan), ("WAN", state.wan), ("DNS", state.dns)]
    if state.extra_host:
        series.insert(2, ("CUSTOM", state.extra))
    with state.lock:
        for name, deq in series:
            vals = [s.v for s in deq if s.v is not None]
            extra = ""
            if vals:
                extra = f", avg {statistics.fmean(vals):.1f}" \
                        f", p50 {pctl(vals, .5):.1f}, p95 {pctl(vals, .95):.1f} ms"
            print(f"{name}: {len(deq)} samples, {len(vals)} ok{extra}")
        print("gateway:", state.gateway, "| wifi:", state.wifi)
        lan_ok = None if not state.lan else state.lan[-1].v is not None
        wan_ok = None if not state.wan else state.wan[-1].v is not None
        wan_tcp_ok = state.wan_tcp_ok
        dns_bad = dns_failing(state.dns)
    key = status_key(lan_ok, wan_ok, wan_tcp_ok, dns_bad)
    print(f"status: {key} — {status_reason(key, wan_tcp_ok)}")
    for e in state.events:
        print(f"  [{e.t}] {e.v[0]}")


def main():
    ap = argparse.ArgumentParser(description="WiFi / Network Monitor")
    ap.add_argument("--interval", type=float, default=1.0, help="probe interval seconds")
    ap.add_argument("--window", type=int, default=300, help="history window (samples)")
    ap.add_argument("--wan", default=None,
                    help="WAN probe host (IP or hostname; default: last saved "
                         "or 1.1.1.1)")
    ap.add_argument("--extra", default=None,
                    help="optional custom probe target (IP or hostname, "
                         "e.g. an internal routed hop)")
    ap.add_argument("--extra-tcp-port", type=int, default=None,
                    help="TCP port for the custom-target cross-check probe "
                         "(default: last saved or 443). "
                         "(0 = disable; default 443). When ICMP to the custom "
                         "target fails, a TCP connect distinguishes 'host "
                         "down' from 'ICMP blocked/rate-limited'; the result "
                         "is logged to the extra_tcp_ms CSV column")
    ap.add_argument("--dns-server", default=None,
                    help="DNS probe server ('auto' = use system DNS; "
                         "default: last saved or auto)")
    ap.add_argument("--dns-name", default="www.google.com", help="DNS probe name")
    ap.add_argument("--no-gui", action="store_true", help="headless diagnostic mode")
    ap.add_argument("--duration", type=float, default=5.0, metavar="SECONDS",
                    help="with --no-gui: seconds to probe (0 = run until Ctrl+C; "
                         "default 5)")
    ap.add_argument("--serve", action="store_true",
                    help="act as a load-test peer (mini-iperf server); Ctrl+C to stop")
    ap.add_argument("--port", type=int, default=DEFAULT_LOAD_PORT,
                    help="load-test server port (default 5215)")
    ap.add_argument("--load-test", metavar="HOST",
                    help="run a load test against HOST (needs a --serve peer, "
                         "or --rude) then exit")
    ap.add_argument("--load-dir", choices=("down", "up", "both"), default="both",
                    help="load test direction (default both)")
    ap.add_argument("--load-seconds", type=float, default=15.0,
                    help="load test duration (default 15)")
    ap.add_argument("--load-streams", type=int, default=4,
                    help="parallel streams (default 4)")
    ap.add_argument("--load-mbps", type=float, default=0.0,
                    help="rate cap in Mbps (0 = flat out)")
    ap.add_argument("--rude", action="store_true",
                    help="with --load-test: rude UDP blast (no peer needed)")
    ap.add_argument("--rude-port", type=int, default=9,
                    help="rude mode target port (default 9 = discard)")
    ap.add_argument("--mtu", metavar="HOST", nargs="?", const="", default=None,
                    help="path-MTU / PMTUD probe to HOST (default: the gateway); "
                         "probes and exits")
    ap.add_argument("--log", action="store_true",
                    help="start CSV logging immediately (same as the Logging button)")
    ap.add_argument("--log-dir", metavar="DIR", default=None,
                    help="directory for CSV logs (default: 'logs' next to this "
                         "script, falling back to ~/NetworkMonitorLogs)")
    args = ap.parse_args()

    if args.extra_tcp_port is not None and not (0 <= args.extra_tcp_port <= 65535):
        ap.error("--extra-tcp-port must be 0–65535")

    if args.mtu is not None:
        cli_mtu_probe(args.mtu or get_default_gateway()
                      or args.wan or DEFAULT_SETTINGS["wan_host"])
        return

    if args.serve:
        load_server(args.port)
        return
    if args.load_test:
        cli_load_test(args.load_test, seconds=args.load_seconds,
                      streams=args.load_streams, direction=args.load_dir,
                      mbps=args.load_mbps, rude=args.rude, rude_port=args.rude_port)
        return

    # Merge persisted probe targets: an explicitly-given CLI flag wins, then
    # whatever the user last set through the GUI (settings.json), then the
    # built-in defaults. Applies to GUI and headless runs alike.
    eff = effective_settings(
        {"wan_host": args.wan, "extra_host": args.extra,
         "extra_tcp_port": args.extra_tcp_port, "dns_server": args.dns_server},
        load_settings())

    state = State(args.window)
    collector = Collector(state, args.interval, eff["wan_host"], eff["dns_server"],
                          args.dns_name, eff["extra_host"], eff["extra_tcp_port"])
    # Restore an explicit (non-'auto') saved DNS target into the state so the
    # dns_server CSV column is populated from the first row — same effect as
    # applying it in the GUI, but without emitting an event. The 'auto' path
    # is unchanged (system DNS resolves on the first tick).
    state.dns_server = initial_dns_state(eff["dns_server"])

    if args.log:
        path = collector.start_logging(args.log_dir)
        if path:
            print(f"Logging to {path}")

    if args.no_gui:
        headless(state, collector, seconds=args.duration)
        return

    collector.start()
    Dashboard(state, collector).mainloop()


if __name__ == "__main__":
    main()
