#!/usr/bin/env python3
"""Self-test for the status decision table in network_monitor.py.

Runs without GUI and without any network access — it only exercises the
pure helper functions (status_key / status_reason / dns_failing).

Usage:  python tests_status.py
"""

from network_monitor import dns_failing, status_key, status_reason


class FakeSample:
    """Minimal stand-in for network_monitor.Sample (only .v is used)."""

    def __init__(self, v):
        self.v = v


def samples(*vs):
    return [FakeSample(v) for v in vs]


checks = 0


def check(name, got, want):
    global checks
    assert got == want, f"FAIL {name}: got {got!r}, want {want!r}"
    checks += 1
    print(f"  ok  {name}: {got}")


# ---- status_key: the decision table ---------------------------------------
print("status_key decision table:")
check("no samples yet            -> STARTING",
      status_key(None, None, None, False), "STARTING")
check("LAN ok + WAN ok            -> ONLINE",
      status_key(True, True, None, False), "ONLINE")
check("LAN ok + WAN ok + DNS bad  -> DNS PROBLEM",
      status_key(True, True, None, True), "DNS PROBLEM")
check("LAN ok + WAN ICMP down + TCP 443 ok -> NO INTERNET",
      status_key(True, False, True, False), "NO INTERNET")
check("LAN ok + WAN ICMP down + TCP 443 down -> NO INTERNET (label kept)",
      status_key(True, False, False, False), "NO INTERNET")
check("LAN ok + WAN down, TCP unknown -> NO INTERNET",
      status_key(True, False, None, False), "NO INTERNET")
check("LAN down + WAN down        -> OFFLINE",
      status_key(False, False, None, False), "OFFLINE")
check("LAN down + WAN ok          -> NO ROUTER",
      status_key(False, True, None, False), "NO ROUTER")
# DNS problems must not mask a WAN outage
check("LAN ok + WAN down + DNS bad -> NO INTERNET (WAN wins)",
      status_key(True, False, True, True), "NO INTERNET")

# ---- status_reason ----------------------------------------------------------
print("status_reason lines:")
check("NO INTERNET + TCP ok",
      status_reason("NO INTERNET", True),
      "router OK · WAN ICMP down · TCP 443 OK — ICMP may be blocked")
check("NO INTERNET + TCP down",
      status_reason("NO INTERNET", False),
      "router OK · WAN ICMP down · TCP 443 down")
check("NO INTERNET + TCP unknown",
      status_reason("NO INTERNET", None),
      "router OK · WAN unreachable")
check("DNS PROBLEM",
      status_reason("DNS PROBLEM"),
      "router OK · WAN OK but DNS failing")
check("OFFLINE",
      status_reason("OFFLINE"),
      "router and WAN both unreachable — link down?")
check("ONLINE", status_reason("ONLINE"), "router OK · WAN ICMP OK")
check("NO ROUTER", status_reason("NO ROUTER"), "WAN OK · router unreachable")
check("STARTING", status_reason("STARTING"), "waiting for first probe…")

# ---- dns_failing: needs 3 consecutive failures, no flapping ----------------
print("dns_failing (needs last 3 samples all failed):")
check("empty series                -> False", dns_failing([]), False)
check("two failures (too few)      -> False", dns_failing(samples(None, None)), False)
check("three failures              -> True",
      dns_failing(samples(None, None, None)), True)
check("one success among last three -> False",
      dns_failing(samples(None, None, 12.5, None)), False)
check("older failures, recent ok   -> False",
      dns_failing(samples(None, None, None, 9.0)), False)
check("last three of four fail     -> True",
      dns_failing(samples(8.0, None, None, None)), True)
check("with n=5, three failures    -> False",
      dns_failing(samples(None, None, None), n=5), False)

# ---- dns_failing must accept State's dns deque (no slicing crash) ----------
print("dns_failing on a real State's deque (Bug 1 regression):")
from collections import deque
from network_monitor import State
st = State(window=8)
for _ in range(4):
    st.dns.append(FakeSample(None))
check("State.dns deque, 4 failures     -> True", dns_failing(st.dns), True)
st.dns.append(FakeSample(3.0))
check("State.dns deque, last is ok      -> False", dns_failing(st.dns), False)

# ---- status_reason's TCP branch: boolean-only contract ---------------------
# st.wan_tcp_ok must only ever hold True / False / None (never a raw RTT),
# otherwise a failed TCP probe would read as the generic "WAN unreachable".
print("status_reason TCP-down contract (False vs None):")
reason_false = status_reason("NO INTERNET", False)
reason_none = status_reason("NO INTERNET", None)
check("TCP False mentions 'TCP 443 down'", "TCP 443 down" in reason_false, True)
check("TCP None is generic (no TCP mention)", "TCP 443" not in reason_none, True)

print(f"\nAll {checks} checks passed.")
