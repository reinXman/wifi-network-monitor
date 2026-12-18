#!/usr/bin/env python3
"""GUI-free / network-free tests for the persisted-settings helpers in
network_monitor.py (effective_settings / load_settings / save_settings).

All file I/O goes through explicit temp directories, so the real logs
folder (and its settings.json) is never touched.

Usage:  python tests_settings.py
"""

import json
import os
import tempfile

from network_monitor import (DEFAULT_SETTINGS, SETTINGS_FILE,
                             effective_settings, initial_dns_state,
                             load_settings, merge_dirty, save_settings)


checks = 0


def check(name, got, want):
    global checks
    assert got == want, f"FAIL {name}: got {got!r}, want {want!r}"
    checks += 1
    print(f"  ok  {name}: {got!r}")


# ---- effective_settings: the precedence table ------------------------------
print("effective_settings precedence (cli flag > saved > default):")
check("cli wins over saved (wan)",
      effective_settings({"wan_host": "9.9.9.9"}, {"wan_host": "8.8.8.8"})["wan_host"],
      "9.9.9.9")
check("cli wins over saved (port 0 = explicit off)",
      effective_settings({"extra_tcp_port": 0}, {"extra_tcp_port": 1234})["extra_tcp_port"],
      0)
check("saved used when cli flag omitted",
      effective_settings({"wan_host": None, "extra_host": None,
                          "extra_tcp_port": None, "dns_server": None},
                         {"wan_host": "8.8.8.8", "extra_host": "hop.local",
                          "extra_tcp_port": 8080, "dns_server": "9.9.9.9"}),
      {"wan_host": "8.8.8.8", "extra_host": "hop.local",
       "extra_tcp_port": 8080, "dns_server": "9.9.9.9"})
check("defaults when cli omitted and nothing saved",
      effective_settings({"wan_host": None, "extra_host": None,
                          "extra_tcp_port": None, "dns_server": None}, {}),
      DEFAULT_SETTINGS)
check("partial save: only wan restored, rest defaults",
      effective_settings({"wan_host": None, "extra_host": None,
                          "extra_tcp_port": None, "dns_server": None},
                         {"wan_host": "8.8.8.8"}),
      {"wan_host": "8.8.8.8", "extra_host": None,
       "extra_tcp_port": 443, "dns_server": "auto"})
check("cli empty-string extra clears a saved target",
      effective_settings({"extra_host": ""}, {"extra_host": "hop.local"})["extra_host"],
      None)

# ---- save/load round-trip (explicit temp dir) -------------------------------
print("save/load round-trip (temp dir):")
tmp = tempfile.mkdtemp(prefix="nm_test_settings_")
s = {"wan_host": " 9.9.9.9 ", "extra_host": "hop.local",
     "extra_tcp_port": 8080, "dns_server": "auto"}
check("save returns True", save_settings(s, tmp), True)
got = load_settings(tmp)
check("round-trip values (strings stripped)", got,
      {"wan_host": "9.9.9.9", "extra_host": "hop.local",
       "extra_tcp_port": 8080, "dns_server": "auto"})
check("no .tmp left behind (atomic replace)",
      os.path.exists(os.path.join(tmp, "settings.json.tmp")), False)
with open(os.path.join(tmp, "settings.json"), encoding="utf-8") as f:
    check("written file is valid JSON", json.load(f), got)

# ---- corrupt / missing / unreadable files ----------------------------------
print("corrupt / missing files fall back to defaults:")
bad = tempfile.mkdtemp(prefix="nm_test_bad_")
with open(os.path.join(bad, "settings.json"), "w", encoding="utf-8") as f:
    f.write("{this is not json at all")
check("corrupt json -> defaults", load_settings(bad), DEFAULT_SETTINGS)
with open(os.path.join(bad, "settings.json"), "w", encoding="utf-8") as f:
    f.write("[1, 2, 3]")
check("json of the wrong shape (list) -> defaults", load_settings(bad), DEFAULT_SETTINGS)
check("missing dir -> defaults", load_settings(os.path.join(bad, "nope")), DEFAULT_SETTINGS)

# ---- invalid saved values are sanitized ------------------------------------
print("invalid saved values are sanitized:")
check("wrong types everywhere -> defaults",
      effective_settings({}, {"wan_host": 123, "extra_host": 7,
                              "extra_tcp_port": "443", "dns_server": 42}),
      DEFAULT_SETTINGS)
check("port too high -> default", effective_settings({}, {"extra_tcp_port": 99999}),
      DEFAULT_SETTINGS)
check("port negative -> default", effective_settings({}, {"extra_tcp_port": -1}),
      DEFAULT_SETTINGS)
check("bool is not a port", effective_settings({}, {"extra_tcp_port": True}),
      DEFAULT_SETTINGS)
check("empty strings fall back",
      effective_settings({}, {"wan_host": "   ", "dns_server": ""}),
      {"wan_host": "1.1.1.1", "extra_host": None,
       "extra_tcp_port": 443, "dns_server": "auto"})

# ---- merge_dirty: dirty-field overlay (Bug 1a) ------------------------------
print("merge_dirty: only applied fields override, rest preserved:")
saved = {"wan_host": "1.1.1.1", "extra_host": "hop.local",
         "extra_tcp_port": 8080, "dns_server": "9.9.9.9"}
check("empty dirty dict -> saved unchanged (copy)",
      merge_dirty(saved, {}), saved)
check("dirty dict is not mutated", merge_dirty(saved, {}),
      {"wan_host": "1.1.1.1", "extra_host": "hop.local",
       "extra_tcp_port": 8080, "dns_server": "9.9.9.9"})
check("single dirty key overrides only that key",
      merge_dirty(saved, {"dns_server": "auto"}),
      {"wan_host": "1.1.1.1", "extra_host": "hop.local",
       "extra_tcp_port": 8080, "dns_server": "auto"})
check("two dirty keys (targets apply)",
      merge_dirty(saved, {"wan_host": "8.8.8.8", "extra_host": None}),
      {"wan_host": "8.8.8.8", "extra_host": None,
       "extra_tcp_port": 8080, "dns_server": "9.9.9.9"})
check("all four dirty keys (full GUI apply)",
      merge_dirty(saved, {"wan_host": "8.8.8.8", "extra_host": "x.y",
                          "extra_tcp_port": 0, "dns_server": "1.0.0.1"}),
      {"wan_host": "8.8.8.8", "extra_host": "x.y",
       "extra_tcp_port": 0, "dns_server": "1.0.0.1"})
check("unknown dirty keys are ignored",
      merge_dirty(saved, {"bogus_key": 1, "dns_server": "auto"}),
      {"wan_host": "1.1.1.1", "extra_host": "hop.local",
       "extra_tcp_port": 8080, "dns_server": "auto"})
check("dirty value equal to saved value is a no-op",
      merge_dirty(saved, {"wan_host": "1.1.1.1"}), saved)
check("saved dict not mutated by merge",
      saved, {"wan_host": "1.1.1.1", "extra_host": "hop.local",
              "extra_tcp_port": 8080, "dns_server": "9.9.9.9"})

# apply-then-save end-to-end on disk: simulate instance A saving, then
# instance B applying only a DNS change and merging over A's newer file
tmp2 = tempfile.mkdtemp(prefix="nm_test_dirty_")
check("instance A saves full settings",
      save_settings({"wan_host": "9.9.9.9", "extra_host": "a.local",
                     "extra_tcp_port": 1234, "dns_server": "8.8.8.8"}, tmp2), True)
check("instance B merge (only dns applied) then save",
      save_settings(merge_dirty(load_settings(tmp2), {"dns_server": "auto"}),
                    tmp2), True)
check("B's save kept A's other fields",
      load_settings(tmp2),
      {"wan_host": "9.9.9.9", "extra_host": "a.local",
       "extra_tcp_port": 1234, "dns_server": "auto"})

# ---- save_settings: unique temp files, no leftovers (Bug 1b) -----------------
print("save_settings: unique per-write temp files, cleanup on failure:")
tmp3 = tempfile.mkdtemp(prefix="nm_test_tmpfile_")
check("save #1 ok", save_settings(DEFAULT_SETTINGS, tmp3), True)
check("save #2 ok", save_settings(DEFAULT_SETTINGS, tmp3), True)
leftovers = [n for n in os.listdir(tmp3)
             if n.startswith(SETTINGS_FILE + ".") and n.endswith(".tmp")]
check("no *.tmp leftovers after successful saves", leftovers, [])
check("no legacy fixed-name settings.json.tmp either",
      os.path.exists(os.path.join(tmp3, "settings.json.tmp")), False)
check("exactly one settings.json after two saves",
      [n for n in os.listdir(tmp3) if n == SETTINGS_FILE], [SETTINGS_FILE])

# forced failure: settings dir path is a plain file -> open() raises inside
notdir2 = os.path.join(tmp3, "plain.file")
with open(notdir2, "w", encoding="utf-8") as f:
    f.write("x")
check("save into a non-directory -> False", save_settings(DEFAULT_SETTINGS, notdir2), False)
check("forced-failure save leaves no temp file behind",
      [n for n in os.listdir(tmp3) if n.endswith(".tmp")], [])

# ---- initial_dns_state: startup DNS wiring (Bug 2) ---------------------------
print("initial_dns_state: explicit server restored, 'auto' stays None:")
check("explicit server returned unchanged", initial_dns_state("9.9.9.9"), "9.9.9.9")
check("explicit hostname returned unchanged", initial_dns_state("dns.quad9.net"),
      "dns.quad9.net")
check("surrounding whitespace stripped", initial_dns_state("  9.9.9.9  "), "9.9.9.9")
check("'auto' -> None (system DNS picked up on first tick)",
      initial_dns_state("auto"), None)
check("None -> None", initial_dns_state(None), None)
check("blank string -> None", initial_dns_state("   "), None)
check("non-string -> None", initial_dns_state(42), None)

# ---- save failures reported, never raised ----------------------------------
print("save failures are reported as False, never raised:")
notdir = os.path.join(tmp, "plain.file")
with open(notdir, "w", encoding="utf-8") as f:
    f.write("x")
check("save into a non-directory -> False",
      save_settings(DEFAULT_SETTINGS, notdir), False)

print(f"\nAll {checks} checks passed.")
