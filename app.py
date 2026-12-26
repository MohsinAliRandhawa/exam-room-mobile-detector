"""
Mobile Detector LIVE - passive mobile detection tool for exam rooms.

This tool only LISTENS; it never jams signals.
- Wi-Fi scan: nearby Wi-Fi networks and their signal strength
- ARP scan: active devices on the local network (IP + MAC)
- Monitoring: rescans every few seconds and raises an ALERT for new devices
- Known devices: add your own phone/laptop to the allowed list to ignore it

Uses only the Python standard library; nothing needs to be installed.
Linux/Ubuntu first (NetworkManager nmcli fresh rescan + active
subnet discovery); also runs on Windows (netsh).
Run it with:  python app.py   on Windows
              python3 app.py  on Ubuntu/Linux
"""

import argparse
import json
import math
import webbrowser
import os
import socket
import platform
import re
import shutil
import subprocess
import sys
import threading
import uuid
import time
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KNOWN_FILE = os.path.join(BASE_DIR, "known_devices.json")
LOG_FILE = os.path.join(BASE_DIR, "detector_log.txt")

IS_WINDOWS = platform.system().lower().startswith("win")
IS_LINUX = platform.system().lower().startswith("linux")
# The command name to show in help text: Ubuntu has python3, not python.
PYTHON_CMD = "python" if IS_WINDOWS else "python3"

# Windows consoles often use cp1252/cp437: printing an SSID with special
# characters could crash or garble. Force UTF-8 output with safe fallback.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# On Windows, hide the console window of every helper command
# (netsh/arp/ping run every few seconds and would flash black boxes).
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0


def decode_os_output(raw):
    """Decode command output bytes from the operating system.

    Windows netsh/arp/ping print in the console code page (often
    cp437/cp850 OEM, sometimes cp1252 ANSI), NOT UTF-8. Decoding as
    UTF-8 garbles SSIDs with special characters. Try UTF-8 first
    (Linux), then the Windows code pages.
    """
    if not raw:
        return ""
    for enc in ("utf-8", "cp1252", "cp437"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log_line(text):
    """Show on screen and also write to the log file."""
    line = f"[{now_text()}] {text}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def run_command(args):
    """Run a command and return its output text. Empty string on failure."""
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            timeout=30,
            creationflags=NO_WINDOW,
        )
        return decode_os_output(result.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return ""


MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

def is_real_mac(mac):
    """True only for a real 6-octet MAC/BSSID as reported by the OS.
    Internal/demo ids (e.g. DEMO:01) are NOT MAC addresses and must
    never be displayed as one."""
    return bool(mac and MAC_RE.match(str(mac).strip()))

def is_real_ip(ip):
    if not ip: return False
    parts=str(ip).strip().split(".")
    return len(parts)==4 and all(x.isdigit() and 0<=int(x)<=255 for x in parts)

def normalise_mac(mac):
    """Normalise a MAC address to one form: AA:BB:CC:DD:EE:FF"""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(cleaned) != 12:
        return (mac or "").strip().upper()
    return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2)).upper()


# ---------------------------------------------------------------------------
# Known / allowed devices
# ---------------------------------------------------------------------------

def load_known():
    """Read the allowed MAC list from known_devices.json."""
    if not os.path.exists(KNOWN_FILE):
        return {}
    try:
        with open(KNOWN_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    known = {}
    if isinstance(data, dict):
        for mac, name in data.items():
            known[normalise_mac(mac)] = str(name)
    elif isinstance(data, list):
        for mac in data:
            known[normalise_mac(mac)] = "Allowed device"
    return known


def save_known(known):
    with open(KNOWN_FILE, "w", encoding="utf-8") as f:
        json.dump(known, f, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Wi-Fi scan
# ---------------------------------------------------------------------------

def parse_netsh_wifi(text):
    """Parse the output of `netsh wlan show networks mode=bssid`."""
    networks = []
    current_ssid = None
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        ssid_match = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
        if ssid_match:
            current_ssid = ssid_match.group(1).strip() or "(hidden network)"
            continue
        bssid_match = re.match(r"^BSSID\s+\d+\s*:\s*([0-9A-Fa-f:.-]+)$", line)
        if bssid_match:
            current = {
                "ssid": current_ssid or "(unknown)",
                "bssid": normalise_mac(bssid_match.group(1)),
                "signal": None,
                "channel": None,
            }
            networks.append(current)
            continue
        if current is None:
            continue
        signal_match = re.match(r"^Signal\s*:\s*(\d+)\s*%", line, re.I)
        if signal_match:
            current["signal"] = int(signal_match.group(1))
            continue
        channel_match = re.match(r"^Channel\s*:\s*(\d+)", line, re.I)
        if channel_match:
            current["channel"] = int(channel_match.group(1))
    return networks


def split_nmcli_line(line):
    """Split one `nmcli -t` line into fields.

    In terse mode nmcli separates fields with ':' and escapes any ':' or
    '\\' inside a value with a backslash. That matters for the BSSID,
    which arrives like AA\\:BB\\:CC\\:DD\\:EE\\:FF, and for SSIDs that
    contain a colon. A plain split(':') would break both.
    """
    fields = []
    current = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            current.append(line[i + 1])
            i += 2
        elif ch == ":":
            fields.append("".join(current))
            current = []
            i += 1
        else:
            current.append(ch)
            i += 1
    fields.append("".join(current))
    return fields


def parse_linux_wifi(text):
    """Parse `nmcli -t -f SSID,BSSID,SIGNAL,CHAN,FREQ device wifi list`.

    SIGNAL is a percentage from 0 to 100, the same scale Windows reports,
    so distance/trend logic works unchanged on Linux.
    """
    networks = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        parts = split_nmcli_line(raw)
        if len(parts) < 3:
            continue
        ssid = parts[0].strip() or "(hidden network)"
        bssid = normalise_mac(parts[1])
        if len(re.sub(r"[^0-9A-Fa-f]", "", parts[1])) != 12:
            continue
        signal = int(parts[2]) if parts[2].strip().isdigit() else None
        channel = None
        if len(parts) >= 4 and parts[3].strip().isdigit():
            channel = int(parts[3].strip())
        frequency = parts[4].strip() if len(parts) >= 5 else None
        networks.append(
            {"ssid": ssid, "bssid": bssid, "signal": signal,
             "channel": channel, "frequency": frequency}
        )
    return networks


NMCLI_FIELDS = "SSID,BSSID,SIGNAL,CHAN,FREQ"
NMCLI_MISSING = (
    "Wi-Fi scan failed: nmcli was not found on this system. "
    "On Ubuntu it comes with NetworkManager; install it with "
    "'sudo apt install network-manager', make sure Wi-Fi is ON, "
    "then run the program again."
)


def trigger_linux_rescan():
    """Ask NetworkManager to start a fresh Wi-Fi scan (best effort).

    NetworkManager throttles scan requests: asking too often is
    silently ignored or answered with "Scanning not allowed
    immediately following previous scan", and the cached list then
    keeps showing old/partial results (routers missing, signals
    frozen). That is why the live scanner now does ONE proper fresh
    scan per cycle and waits for it (scan_wifi_linux fresh=True)
    instead of firing background rescans and polling the cache.
    This helper stays for callers that only want to nudge a scan.
    """
    if shutil.which("nmcli") is None:
        return
    def _run():
        run_command(["nmcli", "device", "wifi", "rescan"])
    threading.Thread(target=_run, daemon=True).start()


def scan_wifi_linux(fresh=True):
    """Wi-Fi scan on Linux through NetworkManager's nmcli.

    fresh=True (the live scanner, every cycle): first ask
    NetworkManager for a hardware rescan, then list with
    `--rescan yes`, which WAITS for that scan to finish and returns
    the complete fresh list — every access point heard, weak ones
    included, each BSSID separate. Polling the cached list instead
    (`--rescan no`) was the bug behind "routers missing / signal
    never changes": NetworkManager throttles background scan
    requests, so the cache stayed old and partial. This call takes
    a few seconds; it runs in the background scanner thread, never
    blocking the screen. If the forced rescan is throttled and
    returns nothing, fall back to the latest known list rather than
    showing an empty screen.
    fresh=False reads NetworkManager's latest results instantly.
    """
    if shutil.which("nmcli") is None:
        return [], NMCLI_MISSING
    if fresh:
        run_command(["nmcli", "device", "wifi", "rescan"])
    mode = "yes" if fresh else "no"
    output = run_command(
        ["nmcli", "-t", "-f", NMCLI_FIELDS, "device", "wifi", "list",
         "--rescan", mode]
    )
    if not output.strip() and fresh:
        output = run_command(
            ["nmcli", "-t", "-f", NMCLI_FIELDS, "device", "wifi", "list",
             "--rescan", "no"]
        )
    if not output.strip():
        return [], (
            "Wi-Fi scan found nothing. Is the laptop Wi-Fi ON and is "
            "NetworkManager running? On Ubuntu, check the Wi-Fi icon in "
            "the top bar, then try again."
        )
    return parse_linux_wifi(output), None


def scan_wifi(fresh=True):
    """Return the list of nearby Wi-Fi networks.

    On Windows, netsh returns the driver's latest scan results; Windows
    rescans by itself in the background, so this call is normally fast.
    """
    if IS_WINDOWS:
        # No administrator rights are needed for this command.
        output = run_command(["netsh", "wlan", "show", "networks", "mode=bssid"])
        networks = parse_netsh_wifi(output)
        if not networks:
            return [], (
                "Wi-Fi scan found no networks. On Windows check: "
                "1) Wi-Fi is ON, 2) Settings > Privacy & security > "
                "Location is ON and desktop apps may use location "
                "(Windows 11 hides Wi-Fi scans without it), "
                "3) the WLAN AutoConfig service is running."
            )
        return networks, None
    return scan_wifi_linux(fresh=fresh)


# ---------------------------------------------------------------------------
# ARP scan (active devices on the local network)
# ---------------------------------------------------------------------------

def parse_arp(text):
    """Parse `arp -a` output: IP and MAC pairs."""
    devices = []
    seen = set()
    ip_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    mac_re = re.compile(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b")
    for raw in text.splitlines():
        ip_match = ip_re.search(raw)
        mac_match = mac_re.search(raw)
        if not ip_match or not mac_match:
            continue
        ip = ip_match.group(1)
        if not is_real_ip(ip):
            continue
        mac = normalise_mac(mac_match.group(1))
        if not is_real_mac(mac):
            continue
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            continue
        if ip.endswith(".255") or ip.startswith("224.") or ip.startswith("239."):
            continue
        if mac in seen:
            continue
        seen.add(mac)
        devices.append({"ip": ip, "mac": mac})
    return devices


def parse_ip_neigh(text, include_state=False):
    """Parse Linux `ip neigh` output: IPv4 + MAC pairs.

    Lines look like:
      192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
    Entries without lladdr (FAILED/INCOMPLETE) and IPv6 lines are skipped.
    """
    devices = []
    seen = set()
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 5 or "lladdr" not in parts:
            continue
        ip = parts[0]
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip):
            continue
        state = parts[-1].upper()
        if state in ("FAILED", "INCOMPLETE", "NONE"):
            continue  # stale neighbour entry, not a real device
        if not is_real_ip(ip):
            continue
        mac = normalise_mac(parts[parts.index("lladdr") + 1])
        if not is_real_mac(mac):
            continue
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            continue
        if ip.endswith(".255") or ip.startswith("224.") or ip.startswith("239."):
            continue
        if mac in seen:
            continue
        seen.add(mac)
        entry = {"ip": ip, "mac": mac}
        if include_state:
            entry["state"] = state
        devices.append(entry)
    return devices


def scan_arp():
    """Return the list of active devices on the local network."""
    if IS_LINUX:
        # `ip neigh` is part of iproute2, present on Ubuntu by default;
        # `arp` (net-tools) often is not installed, so it is only a fallback.
        if shutil.which("ip"):
            output = run_command(["ip", "neigh", "show"])
            devices = parse_ip_neigh(output)
            if devices:
                return devices, None
        if shutil.which("arp"):
            output = run_command(["arp", "-a"])
            devices = parse_arp(output)
            if devices:
                return devices, None
        return [], (
            "No local-network devices found yet. Connect the laptop to "
            "the Wi-Fi network first; devices appear after some traffic."
        )
    output = run_command(["arp", "-a"])
    if not output.strip():
        return [], "ARP scan failed. Is the laptop connected to a network?"
    return parse_arp(output), None

# ---------------------------------------------------------------------------
# LAN response time (ping) — real measured quantity to spread network
# devices on the map. ARP/ip-neighbour gives no signal strength, so all
# LAN devices used to sit on one ring. Ping response time is measured
# per device (parallel, cached); it is only a rough proxy (a busy device
# can reply slowly even when near), so the UI labels it "response X ms"
# and the ring position "estimated from response time", never metres.
# ---------------------------------------------------------------------------
_ping_cache = {"at": 0.0, "ms": {}, "running": False}
_ping_lock = threading.Lock()
PING_EVERY = 6.0

def parse_ping_ms(text):
    m = re.search(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", text or "", re.I)
    return round(float(m.group(1)), 1) if m else None

def ping_one(ip):
    if not is_real_ip(ip):
        return None
    if IS_WINDOWS:
        args = ["ping", "-n", "1", "-w", "700", ip]
    else:
        args = ["ping", "-c", "1", "-W", "1", ip]
    try:
        r = subprocess.run(args, capture_output=True, timeout=3,
                           creationflags=NO_WINDOW)
        return parse_ping_ms(decode_os_output(r.stdout))
    except (OSError, subprocess.TimeoutExpired):
        return None

def _refresh_pings(ips):
    results = {}
    def work(ip):
        ms = ping_one(ip)
        if ms is not None:
            results[ip] = ms
    threads = [threading.Thread(target=work, args=(ip,), daemon=True) for ip in ips]
    for t in threads: t.start()
    for t in threads: t.join(timeout=4)
    with _ping_lock:
        _ping_cache["ms"] = results
        _ping_cache["at"] = time.time()
        _ping_cache["running"] = False

def ping_times(ips):
    """Cached {ip: ms}; refreshes in background, never blocks the screen."""
    ips = [ip for ip in dict.fromkeys(ips) if is_real_ip(ip)]
    with _ping_lock:
        stale = time.time() - _ping_cache["at"] >= PING_EVERY and not _ping_cache["running"]
        if stale and ips:
            _ping_cache["running"] = True
    if stale and ips:
        threading.Thread(target=_refresh_pings, args=(ips,), daemon=True).start()
    with _ping_lock:
        return dict(_ping_cache["ms"])

def response_radius_m(ms):
    """Display radius (map metres) from ping response: fast reply =
    near the centre, slow reply = farther out. Estimated proxy only."""
    if ms is None:
        return None
    return round(min(19.0, 2.0 + 9.0 * math.log10(1.0 + ms)), 1)  # 1ms~4.7, 5ms~9, 20ms~13.9, 100ms~19 (display only)


# --- This laptop + real hostnames (never invented) ---
def own_mac():
    """This laptop's real MAC from the OS, or None if not trustworthy.
    uuid.getnode() may invent a random value when no MAC is found;
    that invented value has the multicast bit set — reject it."""
    try:
        node = uuid.getnode()
    except Exception:
        return None
    if not node or (node >> 40) & 1:
        return None
    mac = ":".join(f"{(node >> shift) & 0xFF:02X}" for shift in (40,32,24,16,8,0))
    return mac if is_real_mac(mac) and mac != "00:00:00:00:00:00" else None

_hostname_cache = {}
_hostname_lock = threading.Lock()

def lookup_hostname(ip):
    """Real hostname for a LAN device, or None. Reverse DNS (router
    often answers) plus mDNS via avahi if present. Cached; a name is
    only returned when a resolver actually answered with one."""
    if not is_real_ip(ip):
        return None
    now = time.time()
    with _hostname_lock:
        hit = _hostname_cache.get(ip)
        if hit and now - hit[0] < 300:
            return hit[1]
    name = None
    try:
        socket.setdefaulttimeout(1.5)
        host = socket.gethostbyaddr(ip)[0].strip().rstrip(".")
        if host and host != ip and not is_real_ip(host):
            name = host.split(".")[0]
    except (OSError, socket.herror, socket.gaierror):
        name = None
    finally:
        socket.setdefaulttimeout(None)
    if not name and IS_LINUX and shutil.which("avahi-resolve-address"):
        try:
            r = subprocess.run(["avahi-resolve-address", ip],
                               capture_output=True, timeout=3)
            parts = decode_os_output(r.stdout).split()
            if len(parts) >= 2 and parts[1] != ip:
                name = parts[1].rstrip(".").removesuffix(".local")
        except (OSError, subprocess.TimeoutExpired):
            pass
    with _hostname_lock:
        _hostname_cache[ip] = (now, name)
    return name

def hostnames_for(ips):
    """{ip: hostname} for the ips that really resolve, in parallel."""
    out = {}
    def work(ip):
        n = lookup_hostname(ip)
        if n:
            out[ip] = n
    threads = [threading.Thread(target=work, args=(ip,), daemon=True)
               for ip in dict.fromkeys(ips)]
    for t in threads: t.start()
    for t in threads: t.join(timeout=4)
    return out

# ---------------------------------------------------------------------------
# Active subnet discovery (why "My Network Devices" showed only 1)
# ---------------------------------------------------------------------------
# `ip neigh` / `arp -a` only list devices this laptop has ALREADY
# talked to. A phone that just joined the Wi-Fi, or was switched on,
# is invisible until something contacts it — that was the "only one
# device, toggling changes nothing" bug. Fix: every scan cycle,
# ping-sweep the whole local /24 in parallel (bounded). Even devices
# that ignore ping must answer the ARP request the kernel sends
# first, so they land in the neighbour table with their real MAC;
# then `ip neigh` is read. A device that is gone stops answering
# ARP, its entry turns FAILED, and after a few missed cycles it is
# removed from the screen. Only the local subnet is swept, nothing
# leaves the home network, and IP addresses are used internally
# only — they are never shown on screen.

def local_prefix_len(local_ip):
    """Real subnet prefix length for local_ip (Linux `ip addr`), else 24.
    University networks are often /22 or /23, not /24 — sweeping only
    the /24 would miss devices the router can see."""
    if IS_LINUX and shutil.which("ip"):
        out = run_command(["ip", "-o", "-f", "inet", "addr", "show"])
        m = re.search(re.escape(local_ip) + r"/(\d+)", out or "")
        if m:
            return max(16, min(30, int(m.group(1))))
    return 24

def subnet_hosts(local_ip, prefix_len=None):
    """Host addresses of the local subnet, minus this laptop.
    Capped at 1022 hosts so a huge campus subnet stays a bounded,
    polite sweep; on a bigger subnet the nearest block is swept and
    the UI says the count is only devices that responded."""
    if not _is_private_ipv4(local_ip):
        return []
    prefix_len = prefix_len if prefix_len is not None else local_prefix_len(local_ip)
    prefix_len = max(22, min(30, prefix_len))  # at most a /22 sweep
    ip_int = 0
    for part in local_ip.split("."):
        ip_int = (ip_int << 8) | int(part)
    host_bits = 32 - prefix_len
    network = (ip_int >> host_bits) << host_bits
    hosts = []
    for i in range(1, (1 << host_bits) - 1):
        v = network + i
        addr = ".".join(str((v >> s) & 0xFF) for s in (24, 16, 8, 0))
        if addr != local_ip:
            hosts.append(addr)
    return hosts


def ping_sweep(hosts, ping_fn=None, workers=96):
    """Ping every host in parallel (bounded); return {ip: ms} replies.

    The point is as much the ARP traffic as the replies: contacting
    every address forces the kernel to resolve each live device's
    MAC into the neighbour table.
    """
    ping_fn = ping_fn or ping_one
    replies = {}
    lock = threading.Lock()
    semaphore = threading.Semaphore(workers)

    def work(ip):
        with semaphore:
            ms = ping_fn(ip)
        if ms is not None:
            with lock:
                replies[ip] = ms

    threads = [threading.Thread(target=work, args=(ip,), daemon=True)
               for ip in hosts]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    return replies


def discover_network_devices(sweep_fn=None, neigh_fn=None, local_ip=None):
    """Devices on the local network right now: sweep, then read neigh.

    Returns (devices, error). Each device is {ip, mac, ping_ms}
    (ip internal only, never displayed). A neighbour entry counts as
    present only if it answered this sweep's ping or the kernel
    still marks it REACHABLE/DELAY/PROBE — a leftover STALE entry
    for a device that was switched off is NOT shown as present.
    """
    local_ip = local_ip or detect_lan_ip()
    hosts = subnet_hosts(local_ip) if local_ip else []
    if not hosts:
        devices, error = scan_arp()
        return devices, error
    replies = (sweep_fn or ping_sweep)(hosts)
    # give the kernel a moment to mark unanswered probes FAILED
    time.sleep(0.8)  # let ARP for gone devices fail, not sit in PROBE
    if neigh_fn is not None:
        entries = neigh_fn()
    elif IS_LINUX and shutil.which("ip"):
        entries = parse_ip_neigh(run_command(["ip", "neigh", "show"]),
                                 include_state=True)
    else:
        entries, _ = scan_arp()
        for e in entries:
            e.setdefault("state", "REACHABLE")
    host_set = set(hosts)
    devices = []
    for e in entries:
        ip = e["ip"]
        if ip == local_ip or ip not in host_set:
            continue  # own address / other interface (docker, VPN)
        state = (e.get("state") or "").upper()
        if ip not in replies and state != "REACHABLE":
            # DELAY/PROBE/STALE/FAILED after our own sweep ping is NOT
            # proof of life: pinging a switched-off phone puts its
            # neighbour entry into PROBE, and counting that kept the
            # count stuck at 3 after disconnect (MOON caught this).
            # Only an actual ping reply, or a kernel REACHABLE entry
            # (ARP answered), counts as present.
            continue
        devices.append({"ip": ip, "mac": e["mac"],
                        "ping_ms": replies.get(ip)})
    return devices, None


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def signal_word(signal):
    if signal is None:
        return "signal unknown"
    if signal >= 75:
        return "very close / strong"
    if signal >= 50:
        return "close"
    if signal >= 30:
        return "a little far"
    return "far / weak"


def show_wifi(networks):
    print("\n--- Nearby Wi-Fi Networks ---")
    if not networks:
        print("No Wi-Fi network found.")
        return
    ordered = sorted(networks, key=lambda n: -(n["signal"] or 0))
    for n in ordered:
        signal = f"{n['signal']}%" if n["signal"] is not None else "?"
        channel = n["channel"] if n["channel"] is not None else "?"
        print(
            f"  {n['ssid']:<28} BSSID {n['bssid']}  Signal {signal:>4} "
            f"({signal_word(n['signal'])})  Channel {channel}"
        )


def show_devices(devices, known):
    print("\n--- Active Devices on the Local Network ---")
    if not devices:
        print("No device found.")
        return
    for d in devices:
        tag = ""
        if d["mac"] in known:
            tag = f"  [ALLOWED: {known[d['mac']]}]"
        print(f"  IP {d['ip']:<16} MAC {d['mac']}{tag}")


def do_scan_once():
    known = load_known()
    networks, wifi_error = scan_wifi()
    if wifi_error:
        print(f"\nWi-Fi: {wifi_error}")
    else:
        show_wifi(networks)
    devices, arp_error = scan_arp()
    if arp_error:
        print(f"\nDevices: {arp_error}")
    else:
        show_devices(devices, known)
    unknown = [d for d in devices if d["mac"] not in known]
    print(
        f"\nSummary: {len(networks)} Wi-Fi networks, {len(devices)} devices, "
        f"of which {len(unknown)} unknown (not on the allowed list)."
    )
    return networks, devices


# ---------------------------------------------------------------------------
# Monitoring mode
# ---------------------------------------------------------------------------

def monitor(interval_seconds):
    known = load_known()
    print("=" * 64)
    print("MOBILE DETECTOR - Monitoring started")
    print(f"Scanning every {interval_seconds} seconds. Press Ctrl+C to stop.")
    print(f"Allowed devices: {len(known)} (these will be ignored)")
    print("=" * 64)
    log_line("Monitoring started.")

    seen_devices = {}   # mac -> ip
    seen_networks = {}  # bssid -> ssid
    first_round = True

    try:
        while True:
            networks, wifi_error = scan_wifi()
            devices, arp_error = scan_arp()

            if wifi_error:
                print(f"[{now_text()}] Wi-Fi: {wifi_error}")
            if arp_error:
                print(f"[{now_text()}] Devices: {arp_error}")

            current_devices = {d["mac"]: d["ip"] for d in devices}
            current_networks = {n["bssid"]: n["ssid"] for n in networks}

            if first_round:
                seen_devices = dict(current_devices)
                seen_networks = dict(current_networks)
                unknown = [m for m in current_devices if m not in known]
                log_line(
                    f"First scan: {len(networks)} Wi-Fi networks, "
                    f"{len(devices)} devices ({len(unknown)} unknown). "
                    "New devices will now trigger an alert."
                )
                show_wifi(networks)
                show_devices(devices, known)
                first_round = False
            else:
                for mac, ip in current_devices.items():
                    if mac not in seen_devices:
                        if mac in known:
                            log_line(f"Allowed device appeared: {known[mac]} ({mac}, IP {ip})")
                        else:
                            log_line(
                                f"*** ALERT: NEW UNKNOWN DEVICE! MAC {mac}, IP {ip} "
                                "- a phone/device became active on the network ***"
                            )
                for mac in list(seen_devices):
                    if mac not in current_devices:
                        log_line(f"Device left / switched off: MAC {mac}")
                for bssid, ssid in current_networks.items():
                    if bssid not in seen_networks:
                        log_line(
                            f"*** ALERT: NEW WI-FI NETWORK seen: '{ssid}' "
                            f"(BSSID {bssid}) - someone may have turned on a hotspot ***"
                        )
                seen_devices = dict(current_devices)
                seen_networks = dict(current_networks)
                print(
                    f"[{now_text()}] Scan complete: {len(networks)} networks, "
                    f"{len(devices)} devices. Next scan in {interval_seconds}s...",
                    flush=True,
                )

            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
        log_line("Monitoring stopped (stopped by user).")


# ---------------------------------------------------------------------------
# GUI (standard library tkinter)
# ---------------------------------------------------------------------------

def run_gui():
    try:
        import tkinter as tk
        from tkinter import scrolledtext
    except ImportError:
        print("Could not create the GUI (tkinter not found). Use command-line mode:")
        print(f"  {PYTHON_CMD} app.py scan")
        print(f"  {PYTHON_CMD} app.py monitor")
        if IS_LINUX:
            print("On Ubuntu the GUI needs: sudo apt install python3-tk")
        return

    root = tk.Tk()
    root.title("Mobile Detector - Exam Room")
    root.geometry("760x560")

    title = tk.Label(
        root,
        text="Mobile Detector (Passive - only listens, never jams)",
        font=("Segoe UI", 13, "bold"),
    )
    title.pack(pady=8)

    output = scrolledtext.ScrolledText(root, width=92, height=26, font=("Consolas", 10))
    output.pack(padx=10, pady=6, fill="both", expand=True)

    state = {"monitoring": False, "seen_devices": {}, "seen_networks": {}, "first": True}

    def write(text):
        output.insert("end", text + "\n")
        output.see("end")

    def do_gui_scan():
        known = load_known()
        networks, wifi_error = scan_wifi()
        devices, arp_error = scan_arp()
        write(f"\n[{now_text()}] Scan:")
        if wifi_error:
            write(f"  Wi-Fi: {wifi_error}")
        else:
            for n in sorted(networks, key=lambda x: -(x["signal"] or 0)):
                write(
                    f"  Wi-Fi: {n['ssid']} | {n['bssid']} | "
                    f"Signal {n['signal']}% ({signal_word(n['signal'])})"
                )
        if arp_error:
            write(f"  Devices: {arp_error}")
        else:
            for d in devices:
                tag = f" [ALLOWED: {known[d['mac']]}]" if d["mac"] in known else ""
                write(f"  Device: IP {d['ip']} | MAC {d['mac']}{tag}")

        current_devices = {d["mac"]: d["ip"] for d in devices}
        current_networks = {n["bssid"]: n["ssid"] for n in networks}
        if state["monitoring"] and not state["first"]:
            for mac, ip in current_devices.items():
                if mac not in state["seen_devices"] and mac not in known:
                    write(f"  *** ALERT: NEW UNKNOWN DEVICE! MAC {mac}, IP {ip} ***")
                    log_line(f"GUI ALERT: new unknown device MAC {mac}, IP {ip}")
            for bssid, ssid in current_networks.items():
                if bssid not in state["seen_networks"]:
                    write(f"  *** ALERT: NEW WI-FI NETWORK '{ssid}' ({bssid}) ***")
                    log_line(f"GUI ALERT: new Wi-Fi network '{ssid}' ({bssid})")
        state["seen_devices"] = current_devices
        state["seen_networks"] = current_networks
        state["first"] = False

    def monitor_tick():
        if not state["monitoring"]:
            return
        do_gui_scan()
        root.after(10000, monitor_tick)

    def toggle_monitor():
        state["monitoring"] = not state["monitoring"]
        state["first"] = True
        if state["monitoring"]:
            monitor_button.config(text="Stop Monitoring")
            write("\nMonitoring started: scanning every 10 seconds.")
            monitor_tick()
        else:
            monitor_button.config(text="Start Monitoring")
            write("\nMonitoring stopped.")

    buttons = tk.Frame(root)
    buttons.pack(pady=8)
    tk.Button(buttons, text="Scan Now", width=20, command=do_gui_scan).pack(
        side="left", padx=6
    )
    monitor_button = tk.Button(
        buttons, text="Start Monitoring", width=24, command=toggle_monitor
    )
    monitor_button.pack(side="left", padx=6)

    write("Ready. Press 'Scan Now', or start monitoring.")
    write("Note: this tool cannot tell which student has the phone.")
    root.mainloop()



# ---------------------------------------------------------------------------
# Visual radar (browser animation)
# ---------------------------------------------------------------------------

CALIBRATION_FILE = os.path.join(BASE_DIR, "calibration.json")


def load_calibration():
    """Optional per-device signal offsets from calibration.json.

    Format: {"AA:BB:CC:DD:EE:FF": 8} means "treat this device's signal
    as 8% stronger" (it looked farther than it really is). Negative
    values do the opposite. This lets the user fine-tune the distance
    estimate for a device whose real distance they know.
    """
    if not os.path.exists(CALIBRATION_FILE):
        return {}
    try:
        with open(CALIBRATION_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    offsets = {}
    for mac, value in data.items():
        try:
            offsets[normalise_mac(mac)] = float(value)
        except (TypeError, ValueError):
            continue
    return offsets


def estimate_distance_m(signal, offset=0.0):
    """ESTIMATED distance (metres) from signal %. Not an exact measurement.

    Signal % is converted to approximate dBm (dBm = %/2 - 100), then a
    log-distance path-loss formula gives the distance: -50 dBm at 1 m
    and a path-loss exponent of 3.5. Calibrated 2026-12-24 so typical
    home signals sit in the inner/middle of the map, not the far edge:
    90% -> ~1.4 m, 70% -> ~2.7 m, 50% -> ~5.2 m, 30% -> ~10 m.
    Walls, the phone's position and other factors can make the real
    distance different; `offset` is a per-device calibration in %.
    """
    if signal is None:
        return None  # no signal measured -> distance honestly unknown
    adjusted = min(100.0, max(0.0, signal + offset))
    dbm = adjusted / 2.0 - 100.0
    distance = 10 ** ((-50.0 - dbm) / 35.0)
    return round(min(30.0, max(0.5, distance)), 1)


def smooth_signal(previous, new):
    """EMA smoothing that still reacts fast to real movement.

    Small wobbles (radio noise) are smoothed heavily so the point does
    not jump around; a big jump means the device really moved, so the
    new value gets most of the weight and the screen reacts at once.
    """
    if new is None:
        return None
    if previous is None:
        return new
    change = abs(new - previous)
    weight_new = 0.85 if change >= 15 else 0.55 if change >= 6 else 0.35
    return round(previous + (new - previous) * weight_new, 1)


def clamp_distance(previous, new):
    """Stop the distance estimate teleporting between scans.

    Real movement is gradual; a wild one-scan jump is almost always
    radio noise, so each update may move the estimate by at most 45%.
    """
    if previous is None or new is None or previous <= 0:
        return new
    return round(min(previous * 1.45, max(previous * 0.55, new)), 1)



def compute_trend(history):
    """Trend from signal history [{t, signal}]: approaching / away / stationary.

    The average of the last few samples is compared with the samples
    before them. Only a difference above 4% counts as approaching/away;
    otherwise it is "stationary" — small wobbles must not show a false trend.
    """
    vals = [h["signal"] for h in history if h.get("signal") is not None]
    if len(vals) < 4:
        return {"trend": "stationary", "trend_label": "stationary", "delta": 0}
    recent = vals[-3:]
    earlier = vals[-8:-3] or vals[:-3]
    delta = round(sum(recent) / len(recent) - sum(earlier) / len(earlier), 1)
    if delta >= 4:
        return {"trend": "approaching", "trend_label": "moving closer", "delta": delta}
    if delta <= -4:
        return {"trend": "away", "trend_label": "moving away", "delta": delta}
    return {"trend": "stationary", "trend_label": "stationary", "delta": delta}


class LiveScanner:
    """Continuous background scanning; the screen always gets fresh data.

    A real Wi-Fi scan (netsh) can take longer than 1 second, so scanning
    runs in a background thread and /api/data answers immediately. The
    screen polls for new data several times per second and shows
    honestly how old the data is — it never pretends a fresh hardware
    scan happened when it did not.
    """

    def __init__(self, demo=False):
        self.demo = demo
        self.lock = threading.Lock()
        self.devices = {}       # id -> device dict (including history)
        self.events = []        # new/disappeared device events
        self.scan_count = 0
        self.last_scan_at = None   # epoch seconds of the last completed scan
        self.last_scan_seconds = None
        self.wifi_ms = None        # how long the Wi-Fi read itself took
        self.arp_ms = None         # how long the local-device read took
        self.scan_mode = ""        # honest label: fresh scan / fast poll
        self.scanning = False
        self.note = ""
        self._stop = threading.Event()
        self._thread = None
        self._demo_tick = 0
        self._last_rescan_trigger = 0.0

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            started = time.time()
            with self.lock:
                self.scanning = True
            try:
                fresh, note, wifi_ok, arp_ok = self._scan_once()
            except Exception as exc:  # keep the live screen running even if a scan fails
                fresh, note, wifi_ok, arp_ok = [], f"Scan problem: {exc}", False, False
            finished = time.time()
            with self.lock:
                self._merge(fresh, finished, wifi_ok=wifi_ok, arp_ok=arp_ok)
                self.note = note or ""
                self.scan_count += 1
                self.last_scan_at = finished
                self.last_scan_seconds = round(finished - started, 1)
                self.scanning = False
            # Each real cycle is one proper fresh scan: on Linux a
            # waited nmcli rescan (a few seconds) plus a parallel
            # subnet sweep. The screen polls the snapshot several
            # times per second and shows honestly how old the data
            # is. A short pause between cycles keeps NetworkManager
            # from throttling the next rescan.
            wait = 0.5 if self.demo else 1.0
            self._stop.wait(wait)

    def _scan_once(self):
        if self.demo:
            self._demo_tick += 1
            t = self._demo_tick
            # dummy devices in motion: one moves closer, one moves away,
            # one stays still, one appears and disappears
            # (id, name, signal, kind) - kind "wifi" = nearby router,
            # kind "device" = device on your own network. Demo includes
            # both so the All / My Network / Routers views can be tried.
            plan = [
                ("DEMO:01", "Teacher Hotspot (demo)", 80 + 8 * math.sin(t / 6), "wifi"),
                ("DEMO:02", "Student Mobile — moving closer (demo)",
                 35 + (t % 40) * 1.4, "wifi"),
                ("DEMO:03", "Router — moving away (demo)",
                 85 - (t % 40) * 1.4, "wifi"),
                ("DEMO:04", "Far Network (demo)", 30 + 3 * math.sin(t / 4), "wifi"),
                ("DEMO:06", "My Phone (demo)", 72 + 5 * math.sin(t / 5), "device"),
                ("DEMO:07", "Home Camera (demo)", 58 + 4 * math.sin(t / 7), "device"),
            ]
            if (t // 15) % 2 == 0:
                plan.append(("DEMO:05", "Unknown Device (demo)",
                             66 + 6 * math.sin(t / 3), "wifi"))
            devices = []
            for did, name, sig, kind in plan:
                sig = max(5, min(97, round(sig)))
                devices.append({"id": did, "name": name, "signal": sig,
                                "kind": kind, "channel": None, "mac": None,
                                "sources": [{"wifi": "router"}.get(kind, "device")],
                                "distance_m": estimate_distance_m(sig)})
            return devices, "", True, True
        # Real scan, every cycle:
        # - Linux: ONE fresh nmcli rescan, waited for, complete list
        #   (polling the cache missed routers — NetworkManager
        #   throttles background rescans). Windows: netsh latest.
        # - Local devices: active /24 ping sweep + neighbour read
        #   (ARP alone only shows already-contacted devices).
        # - Both run in PARALLEL threads.
        self.scan_mode = "fresh scan"
        results = {}

        def fetch_wifi():
            t0 = time.time()
            results["wifi"] = scan_wifi(fresh=True)
            self.wifi_ms = round((time.time() - t0) * 1000)

        def fetch_arp():
            t0 = time.time()
            results["arp"] = discover_network_devices()
            self.arp_ms = round((time.time() - t0) * 1000)


        threads = [threading.Thread(target=fetch_wifi, daemon=True),
                   threading.Thread(target=fetch_arp, daemon=True)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=35)
        wifi = results.get("wifi", ([], "Wi-Fi scan timed out."))
        arp = results.get("arp", ([], "Device scan timed out."))
        data = collect_visual_data(demo=False, wifi=wifi, arp=arp)
        # A scan that errored must not make devices "disappear":
        # only count misses against sources that actually scanned.
        return (data["devices"], data.get("note", ""),
                wifi[1] is None, arp[1] is None)

    def _merge(self, fresh, now, wifi_ok=True, arp_ok=True):
        fresh_ids = set()
        calibration = load_calibration()
        for d in fresh:
            fresh_ids.add(d["id"])
            old = self.devices.get(d["id"])
            merged = dict(d)
            # Smooth the signal (fast reaction to real movement, calm
            # against radio noise) and derive distance from the
            # smoothed value, clamped so it cannot teleport.
            merged["raw_signal"] = d["signal"]
            if old is not None:
                merged["signal"] = smooth_signal(old["signal"], d["signal"])
                if merged["signal"] is None:
                    merged["distance_m"] = None
                else:
                    merged["distance_m"] = clamp_distance(
                        old["distance_m"],
                        estimate_distance_m(merged["signal"],
                                            calibration.get(d["id"], 0.0)),
                    )
            history = old["history"] if old else []
            # Polling is fast now, so only record a history point when
            # the signal actually changed or a second has passed —
            # otherwise repeated identical samples would fake a
            # "stationary" trend and flatten the sparkline.
            if (not history or history[-1]["signal"] != merged["signal"]
                    or now - history[-1]["t"] >= 1):
                history = (history + [{"t": round(now),
                                       "signal": merged["signal"]}])[-60:]
            merged["history"] = history
            merged["missed"] = 0
            merged["last_seen"] = now
            merged.update(compute_trend(history))
            if old is None and self.scan_count > 0:
                self._event("new", d, now)
                log_line(f"LIVE ALERT: new device/network '{d['name']}' ({d['id']}) signal {d['signal']}")
            self.devices[d["id"]] = merged
        source_ok = {"router": wifi_ok, "device": arp_ok}
        for did in list(self.devices):
            if did not in fresh_ids:
                dev = self.devices[did]
                # If a source scan failed this cycle, absence proves
                # nothing — keep the device, do not count a miss.
                if not all(source_ok.get(src, True)
                           for src in device_sources(dev)):
                    continue
                dev["missed"] = dev.get("missed", 0) + 1
                # One missed cycle can be flicker. Network devices are
                # removed after 2 missed cycles (disconnect shows
                # quickly), routers after 3. Reconnect shows next cycle.
                limit = 2 if "device" in device_sources(dev) and "router" not in device_sources(dev) else 3
                if dev["missed"] >= limit:
                    self._event("gone", dev, now)
                    log_line(f"Device disappeared: '{dev['name']}' ({did})")
                    del self.devices[did]

    def _event(self, kind, device, now):
        self.events.append({"kind": kind, "id": device["id"],
                            "name": device["name"], "at": round(now),
                            "sources": device.get("sources", [])})
        self.events = self.events[-30:]

    def snapshot(self):
        with self.lock:
            devices = []
            for d in self.devices.values():
                out = {k: v for k, v in d.items() if k != "missed"}
                out["stale"] = d.get("missed", 0) > 0
                devices.append(out)
            return {
                "demo": self.demo,
                "live": True,
                "time": now_text(),
                "server_now": round(time.time(), 1),
                "last_scan_at": self.last_scan_at,
                "last_scan_seconds": self.last_scan_seconds,
                "wifi_ms": self.wifi_ms,
                "arp_ms": self.arp_ms,
                "scan_mode": self.scan_mode,
                "scanning": self.scanning,
                "scan_count": self.scan_count,
                "devices": sorted(devices, key=lambda x: -(x["signal"] or -1)),
                "events": list(self.events),
                "note": self.note,
            }


def device_sources(device):
    """Where an entry came from: "router" (Wi-Fi scan) and/or "device"
    (connected to your own network, from ARP / ip neigh)."""
    sources = device.get("sources")
    if sources:
        return list(sources)
    kind = device.get("kind")
    if kind == "wifi":
        return ["router"]
    return ["device"]


def filter_devices(devices, view):
    """Filter entries for the four views at the top of the screen.

    view "all"       -> routers and your network devices
    view "routers"   -> only nearby routers / Wi-Fi networks (scan results)
    view "devices"   -> only devices connected to your own network
    An entry found by both scans (for example your own router) has both
    sources, appears once in "all", and shows in each single view too.
    """
    if view == "routers":
        return [d for d in devices if "router" in device_sources(d)]
    if view == "devices":
        return [d for d in devices if "device" in device_sources(d)]
    return list(devices)


def collect_visual_data(demo=False, wifi=None, arp=None):
    """Device list for the visualization, as JSON.

    wifi/arp may be pre-fetched (networks, error) / (devices, error)
    tuples so the live scanner can fetch both in parallel threads.
    """
    if demo:
        base = [
            ("DEMO:01", "Teacher Hotspot (demo)", 88, "wifi"),
            ("DEMO:02", "Student Mobile Hotspot (demo)", 62, "wifi"),
            ("DEMO:03", "Router in the Next Room (demo)", 45, "wifi"),
            ("DEMO:04", "Far Network (demo)", 27, "wifi"),
            ("DEMO:05", "Unknown Device (demo)", 74, "wifi"),
            ("DEMO:06", "My Phone (demo)", 72, "device"),
            ("DEMO:07", "Home Camera (demo)", 58, "device"),
        ]
        devices = [
            {"id": i, "name": n, "signal": sig, "kind": kind,
             "sources": [{"wifi": "router"}.get(kind, "device")],
             "mac": None, "channel": None,
             "distance_m": estimate_distance_m(sig)}
            for i, n, sig, kind in base
        ]
        return {"demo": True, "time": now_text(), "devices": devices, "note": ""}

    known = load_known()
    calibration = load_calibration()
    networks, wifi_error = wifi if wifi is not None else scan_wifi()
    devices = []
    by_id = {}
    for n in networks:
        sig = n["signal"]  # None = no reading; stays honestly unknown
        existing = by_id.get(n["bssid"])
        if existing is not None:
            # Same BSSID listed twice: keep the stronger reading.
            # Distinct BSSIDs (even same SSID, e.g. 2.4 + 5 GHz or a
            # neighbour's identical name) are separate entries and
            # are never merged away.
            if (sig or -1) > (existing["signal"] or -1):
                existing["signal"] = sig
                existing["channel"] = n["channel"]
                existing["distance_m"] = (
                    estimate_distance_m(sig, calibration.get(n["bssid"], 0.0))
                    if sig is not None else None)
            continue
        entry = {
            "id": n["bssid"], "name": n["ssid"], "signal": sig, "kind": "wifi",
            "sources": ["router"], "mac": n["bssid"],
            "channel": n["channel"],
            "distance_m": estimate_distance_m(sig, calibration.get(n["bssid"], 0.0)) if sig is not None else None,
        }
        devices.append(entry)
        by_id[entry["id"]] = entry
    arp_devices, _ = arp if arp is not None else discover_network_devices()
    hostnames = hostnames_for([d["ip"] for d in arp_devices])
    pings = ping_times([d["ip"] for d in arp_devices
                        if d.get("ping_ms") is None])
    for d in arp_devices:
        if d.get("ping_ms") is not None:
            pings[d["ip"]] = d["ping_ms"]
    for d in arp_devices:
        existing = by_id.get(d["mac"])
        if existing is not None:
            # Seen in both scans (for example your own router): keep ONE
            # entry, but mark both sources so it shows in every view.
            if "device" not in existing["sources"]:
                existing["sources"].append("device")
            existing["ping_ms"] = pings.get(d["ip"])
            continue
        name = known.get(d["mac"]) or hostnames.get(d["ip"]) or "Network device"
        entry = {
            # ARP/ip-neighbour gives NO signal strength, so signal and
            # distance are honestly unknown (None) — never a made-up
            # value, which put every network device on the same circle.
            "id": d["mac"], "name": name, "signal": None, "kind": "device",
            "sources": ["device"], "mac": d["mac"],
            "channel": None, "distance_m": None,
            "ping_ms": pings.get(d["ip"]),
            "response_radius_m": response_radius_m(pings.get(d["ip"])),
            "hostname": hostnames.get(d["ip"]),
        }
        devices.append(entry)
        by_id[entry["id"]] = entry
    # This laptop itself: the router counts it as a connected device,
    # so the program must too (router 4 vs program 3 was exactly this).
    self_mac = own_mac()
    self_id = self_mac or "THIS-LAPTOP"
    if self_id not in by_id:
        entry = {"id": self_id, "name": "This laptop (you)", "signal": None,
                 "kind": "device", "sources": ["device"], "mac": self_mac,
                 "channel": None, "distance_m": None, "ping_ms": 0,
                 "response_radius_m": 0, "is_self": True,
                 "hostname": socket.gethostname() or None}
        devices.append(entry)
        by_id[self_id] = entry
    else:
        by_id[self_id]["is_self"] = True
    return {"demo": False, "time": now_text(), "devices": devices,
            "note": wifi_error or ""}


def _is_private_ipv4(ip):
    if not is_real_ip(ip):
        return False
    a, b = (int(x) for x in ip.split(".")[:2])
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def detect_lan_ip():
    """Real LAN IP of this laptop (for opening the map on a phone).

    Prefers a private home-network address (192.168.x / 10.x /
    172.16-31.x) so a VPN or virtual adapter address, which the phone
    cannot reach, is not printed as the phone URL.
    """
    candidates = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        candidates.append(sock.getsockname()[0])
        sock.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(info[4][0])
    except OSError:
        pass
    for ip in candidates:
        if _is_private_ipv4(ip):
            return ip
    for ip in candidates:
        if is_real_ip(ip) and not ip.startswith("127."):
            return ip
    return None


def serve_visual(demo=False, port=8765):
    """Local server: radar animation in the browser, data from real scans."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    html_path = os.path.join(BASE_DIR, "visual.html")
    scanner = LiveScanner(demo=demo)
    scanner.start()

    class Handler(BaseHTTPRequestHandler):
        # HTTP/1.1 keep-alive: the browser fetches the model shards and
        # polls /api/data on reused connections instead of reconnecting
        # for every 4 MB shard. ThreadingHTTPServer already serves each
        # connection on its own thread, so model downloads never block
        # behind the background scan / ping sweep.
        protocol_version = "HTTP/1.1"
        daemon_threads = True

        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                payload = {}
            if True:
                self._send(json.dumps({"ok": False, "error": "unknown"}), "application/json")

        def _send(self, body, content_type, cache="no-store"):
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", cache)
            self.end_headers()
            try:
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass  # browser closed the request early; not an error

        def _send_file(self, fpath, content_type):
            # Streamed in chunks with immutable caching: the bundled
            # model files never change, so repeat Camera opens load
            # from the browser cache instead of re-downloading 18 MB.
            size = os.path.getsize(fpath)
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "public, max-age=31536000, immutable")
            self.end_headers()
            try:
                with open(fpath, "rb") as fh:
                    while True:
                        chunk = fh.read(262144)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            if self.path.startswith("/model/"):
                # Bundled camera model + libraries, served locally so
                # Camera mode works with NO internet (local router only).
                name = os.path.basename(self.path.split("?")[0])
                fpath = os.path.join(BASE_DIR, "model", name)
                if name and os.path.isfile(fpath):
                    ctype = ("application/javascript" if name.endswith(".js")
                             else "application/json" if name.endswith(".json")
                             else "application/wasm" if name.endswith(".wasm")
                             else "application/octet-stream")
                    self._send_file(fpath, ctype)
                else:
                    self.send_response(404); self.end_headers()
            elif self.path.startswith("/api/data"):
                # fresh data from the background scanner, answered immediately (no waiting)
                self._send(json.dumps(scanner.snapshot()), "application/json")
            else:
                try:
                    with open(html_path, "r", encoding="utf-8") as f:
                        self._send(f.read().replace("__PHONE_URL__", phone_url), "text/html; charset=utf-8")
                except OSError:
                    self._send("visual.html not found.", "text/plain; charset=utf-8")

    server = None
    for try_port in range(port, port + 10):
        try:
            server = ThreadingHTTPServer(("0.0.0.0", try_port), Handler)
            if try_port != port:
                print(f"Port {port} was busy (already running?), using {try_port}.")
            port = try_port
            break
        except OSError:
            continue
    if server is None:
        print("Could not start: ports 8765-8774 are all busy. "
              "Close the other copy of Mobile Detector and run again.")
        return
    url = f"http://127.0.0.1:{port}/"
    lan_ip = detect_lan_ip()
    phone_url = f"http://{lan_ip}:{port}/" if lan_ip else "(LAN IP not detected)"
    print("=" * 64)
    print("MOBILE DETECTOR - LIVE Signal Radar" + (" (DEMO)" if demo else " (real scan)"))
    print(f"On this laptop:  {url}")
    print(f"On your phone (same Wi-Fi):  {phone_url}")
    print("Phone note: camera may be blocked by the phone browser on http;")
    print("the map and compass should work. If the phone cannot open it,")
    print("allow Python through the firewall (Ubuntu: sudo ufw allow 8765;")
    print("Windows: allow on Private networks).")
    print("Scanning runs continuously by itself; the screen updates several times per second.", flush=True)
    print("No clicking needed. Press Ctrl+C to stop.")
    print("Note: distance is estimated from signal; direction cannot be measured (no compass).")
    print("=" * 64)
    try:
        webbrowser.open(url)
    except Exception:
        print(f"Open your browser yourself and go to: {url}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLive radar stopped.")
        scanner.stop()
        server.shutdown()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Mobile Detector - passive detection tool for exam rooms"
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("scan", help="Scan Wi-Fi + devices once")

    monitor_parser = sub.add_parser("monitor", help="Continuous monitoring, alert on new devices")
    monitor_parser.add_argument(
        "--interval", type=int, default=10,
        help="Seconds between scans (default 10)",
    )

    sub.add_parser("gui", help="Open the small GUI window")

    sub.add_parser("live", help="LIVE radar (real scan, auto-updating) - this is the default")
    sub.add_parser("visual", help="LIVE radar (real scan) - alias for live")
    sub.add_parser("demo", help="Radar demo in the browser (dummy devices)")

    add_parser = sub.add_parser("allow", help="Add your device to the allowed list")
    add_parser.add_argument("mac", help="Device MAC address, for example AA:BB:CC:DD:EE:FF")
    add_parser.add_argument("name", nargs="?", default="Allowed device", help="Device name")

    sub.add_parser("allowed", help="Show the allowed devices list")

    args = parser.parse_args(argv)

    if args.command == "scan":
        do_scan_once()
    elif args.command == "monitor":
        interval = max(3, args.interval)
        monitor(interval)
    elif args.command == "gui":
        run_gui()
    elif args.command in ("visual", "live"):
        serve_visual(demo=False)
    elif args.command == "demo":
        serve_visual(demo=True)
    elif args.command == "allow":
        known = load_known()
        mac = normalise_mac(args.mac)
        known[mac] = args.name
        save_known(known)
        print(f"Added to the allowed list: {args.name} ({mac})")
        print("This device will no longer trigger alerts during monitoring.")
    elif args.command == "allowed":
        known = load_known()
        if not known:
            print("The allowed list is empty. To add your device:")
            print(f'  {PYTHON_CMD} app.py allow AA:BB:CC:DD:EE:FF "My Phone"')
        else:
            print("Allowed devices:")
            for mac, name in known.items():
                print(f"  {name}: {mac}")
    else:
        # with no command, the LIVE radar opens directly
        serve_visual(demo=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
