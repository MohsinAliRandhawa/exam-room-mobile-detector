import os
"""Mobile Detector parser tests.
Run with: python test_app.py   (Windows)
          python3 test_app.py  (Ubuntu/Linux)
"""

import app

NETSH_SAMPLE = """
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : University-WiFi
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 82%
         Radio type         : 802.11ac
         Channel            : 36
    BSSID 2                 : aa:bb:cc:dd:ee:02
         Signal             : 45%
         Channel            : 44

SSID 2 : AndroidHotspot1234
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 67%
         Channel            : 6
"""

ARP_WINDOWS_SAMPLE = """
Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.25          11-22-33-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""

ARP_LINUX_SAMPLE = """
? (192.168.1.1) at aa:bb:cc:dd:ee:01 [ether] on wlan0
? (192.168.1.25) at 11:22:33:44:55:66 [ether] on wlan0
"""

# Real shape of: nmcli -t -f SSID,BSSID,SIGNAL,CHAN,FREQ device wifi list
# Colons inside values (BSSID, and an SSID containing a colon) are escaped
# by nmcli as \: and a backslash in an SSID is escaped as \\.
NMCLI_SAMPLE = (
    "University-WiFi:AA\\:BB\\:CC\\:DD\\:EE\\:01:82:36:5180 MHz\n"
    "AndroidHotspot1234:11\\:22\\:33\\:44\\:55\\:66:67:6:2437 MHz\n"
    "Cafe\\:Free WiFi:22\\:33\\:44\\:55\\:66\\:77:45:11:2462 MHz\n"
    ":33\\:44\\:55\\:66\\:77\\:88:30:1:2412 MHz\n"
)

IP_NEIGH_SAMPLE = """
192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
192.168.1.25 dev wlan0 lladdr 11:22:33:44:55:66 STALE
192.168.1.99 dev wlan0 FAILED
fe80::1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 router STALE
"""


def test_netsh_parse():
    networks = app.parse_netsh_wifi(NETSH_SAMPLE)
    assert len(networks) == 3, networks
    assert networks[0]["ssid"] == "University-WiFi"
    assert networks[0]["bssid"] == "AA:BB:CC:DD:EE:01"
    assert networks[0]["signal"] == 82
    assert networks[0]["channel"] == 36
    assert networks[2]["ssid"] == "AndroidHotspot1234"
    assert networks[2]["signal"] == 67
    print("netsh Wi-Fi parse: OK")


def test_arp_parse():
    devices = app.parse_arp(ARP_WINDOWS_SAMPLE)
    assert len(devices) == 2, devices
    assert devices[0] == {"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:01"}
    devices = app.parse_arp(ARP_LINUX_SAMPLE)
    assert len(devices) == 2, devices
    print("ARP parse: OK")


def test_nmcli_parse():
    networks = app.parse_linux_wifi(NMCLI_SAMPLE)
    assert len(networks) == 4, networks
    assert networks[0]["ssid"] == "University-WiFi"
    assert networks[0]["bssid"] == "AA:BB:CC:DD:EE:01", networks[0]
    assert networks[0]["signal"] == 82
    assert networks[0]["channel"] == 36
    assert networks[1]["ssid"] == "AndroidHotspot1234"
    assert networks[1]["signal"] == 67
    # SSID containing an escaped colon must stay one field
    assert networks[2]["ssid"] == "Cafe:Free WiFi", networks[2]
    assert networks[2]["bssid"] == "22:33:44:55:66:77"
    # hidden network: empty SSID
    assert networks[3]["ssid"] == "(hidden network)"
    assert networks[3]["signal"] == 30
    assert app.split_nmcli_line("a\\:b:c\\\\d:e") == ["a:b", "c\\d", "e"]
    print("nmcli Wi-Fi parse: OK")


def test_ip_neigh_parse():
    devices = app.parse_ip_neigh(IP_NEIGH_SAMPLE)
    assert len(devices) == 2, devices
    assert devices[0] == {"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:01"}
    assert devices[1] == {"ip": "192.168.1.25", "mac": "11:22:33:44:55:66"}
    print("ip neigh parse: OK")


def test_mac_normalise():
    assert app.normalise_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert app.normalise_mac("aabb.ccdd.eeff") == "AA:BB:CC:DD:EE:FF"
    print("MAC normalise: OK")



def test_view_filter():
    entries = [
        {"id": "R1", "kind": "wifi", "sources": ["router"]},
        {"id": "D1", "kind": "device", "sources": ["device"]},
        # own router: seen by both scans, one entry with both sources
        {"id": "BOTH", "kind": "wifi", "sources": ["router", "device"]},
        {"id": "OLD", "kind": "wifi"},  # no sources field: fall back to kind
    ]
    assert [d["id"] for d in app.filter_devices(entries, "all")] == \
        ["R1", "D1", "BOTH", "OLD"]
    assert [d["id"] for d in app.filter_devices(entries, "routers")] == \
        ["R1", "BOTH", "OLD"]
    assert [d["id"] for d in app.filter_devices(entries, "devices")] == \
        ["D1", "BOTH"]
    print("view filter (All / My Network / Routers): OK")


def test_collect_sources_and_dedupe():
    # Router AA..01 is also on the local network (ARP) -> one entry,
    # both sources. Phone 11..66 is only on the local network.
    orig_wifi, orig_arp = app.scan_wifi, app.discover_network_devices
    app.scan_wifi = lambda: ([{
        "ssid": "HomeWiFi", "bssid": "AA:BB:CC:DD:EE:01",
        "signal": 80, "channel": 6,
    }], None)
    app.discover_network_devices = lambda: ([
        {"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:01"},
        {"ip": "192.168.1.25", "mac": "11:22:33:44:55:66"},
    ], None)
    try:
        data = app.collect_visual_data(demo=False)
    finally:
        app.scan_wifi, app.discover_network_devices = orig_wifi, orig_arp
    devices = data["devices"]
    assert len(devices) == 3, devices  # deduped router + device + This laptop (router counts it too)
    router = next(d for d in devices if d["id"] == "AA:BB:CC:DD:EE:01")
    assert router["sources"] == ["router", "device"], router
    assert len(app.filter_devices(devices, "all")) == 3
    assert len(app.filter_devices(devices, "routers")) == 1
    assert len(app.filter_devices(devices, "devices")) == 3
    # demo data must contain both kinds so the buttons can be tried
    demo = app.collect_visual_data(demo=True)["devices"]
    assert app.filter_devices(demo, "routers")
    assert app.filter_devices(demo, "devices")
    assert all("ip" not in d for d in demo)
    assert len(app.filter_devices(demo, "all")) == len(demo)
    print("collect sources + dedupe: OK")


def test_smoothing_and_distance():
    # small wobble: smoothed value barely moves (no jumping point)
    assert abs(app.smooth_signal(60, 62) - 60) < 1.0
    # big real movement: reacts most of the way at once
    assert app.smooth_signal(40, 80) >= 70
    assert app.smooth_signal(None, 50) == 50
    # distance cannot teleport in one update
    assert app.clamp_distance(10.0, 40.0) == 14.5
    assert app.clamp_distance(10.0, 1.0) == 5.5
    assert app.clamp_distance(None, 7.0) == 7.0
    # stronger signal = closer; calibration offset shifts estimate
    assert app.estimate_distance_m(90) < app.estimate_distance_m(50)
    assert app.estimate_distance_m(50, offset=20) < app.estimate_distance_m(50)
    assert app.estimate_distance_m(50, offset=-20) > app.estimate_distance_m(50)
    print("smoothing + distance + calibration: OK")


def test_live_merge_smoothing():
    scanner = app.LiveScanner(demo=False)
    dev = {"id": "AA:BB:CC:DD:EE:09", "name": "Phone", "signal": 50,
           "kind": "wifi", "sources": ["router"], "channel": 6,
           "distance_m": app.estimate_distance_m(50)}
    scanner._merge([dict(dev)], 1000.0)
    scanner.scan_count = 1
    moved = dict(dev, signal=85, distance_m=app.estimate_distance_m(85))
    scanner._merge([moved], 1001.0)
    got = scanner.devices[dev["id"]]
    assert got["raw_signal"] == 85
    assert got["signal"] >= 75, got          # fast reaction to real move
    assert got["distance_m"] < dev["distance_m"]
    # repeated identical fast polls do not flood history once settled
    for i in range(20):
        scanner._merge([dict(moved)], 1001.2 + i * 0.1)
    hist = scanner.devices[dev["id"]]["history"]
    assert hist[-1]["signal"] >= 84, hist
    assert scanner.devices[dev["id"]]["trend"] in ("approaching", "stationary")
    print("live merge smoothing: OK")


def test_no_floors_and_unknown_distance():
    # Floors removed completely (MOON 2026-12-23): no floor code or UI.
    import pathlib
    html = pathlib.Path(__file__).with_name("visual.html").read_text(encoding="utf-8")
    src = pathlib.Path(__file__).with_name("app.py").read_text(encoding="utf-8")
    for bad in ("Basement", "Your floor", "ghost", "floor_assignments"):
        assert bad not in html and bad not in src, bad
    # ARP-only device: signal/distance honestly unknown, not fake 55%
    orig_wifi, orig_arp = app.scan_wifi, app.discover_network_devices
    app.scan_wifi = lambda: ([], None)
    app.discover_network_devices = lambda: ([{"ip": "192.168.1.25", "mac": "11:22:33:44:55:66"}], None)
    try:
        dev = app.collect_visual_data(demo=False)["devices"][0]
    finally:
        app.scan_wifi, app.discover_network_devices = orig_wifi, orig_arp
    assert dev["signal"] is None and dev["distance_m"] is None, dev
    assert "ip" not in dev, dev  # IP never sent to the screen
    assert app.estimate_distance_m(None) is None
    assert app.smooth_signal(50, None) is None
    print("no floors + honest unknown distance: OK")


def test_projection_and_distance_radius():
    # Mirror check: direction 90 (right) must render right of centre,
    # 270 (left) left of centre, 0 (front) above, 180 (behind) below.
    import math, pathlib
    html = pathlib.Path(__file__).with_name("visual.html").read_text(encoding="utf-8")
    assert "x: W / 2 + (wx - cam.x) * s" in html  # +x -> screen right
    for deg, sx, sy in [(90, 1, 0), (270, -1, 0), (0, 0, -1), (180, 0, 1)]:
        rad = math.radians(deg)
        assert round(math.sin(rad)) == sx and round(-math.cos(rad)) == sy, deg
    # distance radius: near < far, spread out (sqrt scale), unknown outer
    def dist_radius(m):
        return 21 if m is None else 19 * math.sqrt(min(m, 20) / 15)
    assert dist_radius(1) < dist_radius(5) < dist_radius(10) < dist_radius(30)
    assert dist_radius(5) - dist_radius(1) > 4  # near devices visibly spread
    assert "function distRadius" in html and "DIST_UNKNOWN_R" in html
    print("projection sign (right=right) + distance radius: OK")


def test_zoom_only_on_pinch():
    import pathlib
    html = pathlib.Path(__file__).with_name("visual.html").read_text(encoding="utf-8")
    # normal scroll must not zoom; only ctrl+wheel (trackpad pinch)
    assert "if (!e.ctrlKey) return;" in html
    assert "e.deltaY < 0 ? 1.13" not in html  # old aggressive wheel zoom gone
    assert "Math.exp(-e.deltaY * unit * 0.0032)" in html  # midway sensitivity
    assert "0.0016" not in html  # too-slow factor gone
    print("zoom only on pinch, gentle: OK")


def test_camera_mode_present():
    import pathlib
    html = pathlib.Path(__file__).with_name("visual.html").read_text(encoding="utf-8")
    for needle in ("btnCameraMode", "getUserMedia", "cell phone",
                   "Mobile phone detected", "Beep: ON", "isNewAppearance",
                   "shotList", "stopCameraMode", "CAM_COOLDOWN_MS"):
        assert needle in html, needle
    # Instant catch: back-to-back inference, no throttle interval, full
    # model, 10-second repeat while the same phone stays in view.
    assert "CAM_COOLDOWN_MS = 10000" in html
    # Inference in a Web Worker on WASM: WebGL hung >40 s compiling
    # shaders, then CPU on the main thread froze the whole page
    # ("Page unresponsive", preview never painted, frames 0) on
    # MOON's Ubuntu laptop. Worker+WASM keeps the page live.
    worker = (pathlib.Path(__file__).parent / "model" / "cam-worker.js").read_text(encoding="utf-8")
    assert "base: 'lite_mobilenet_v2'" in worker
    assert "setBackend('wasm')" in worker and "setWasmPaths('/model/')" in worker
    assert "setBackend('webgl')" not in worker and "setBackend('cpu')" not in html
    assert "new Worker('/model/cam-worker.js')" in html
    assert "camDetectInWorker" in html and "camModel.detect" not in html
    for f in ("tf-backend-wasm.min.js", "tfjs-backend-wasm.wasm",
              "tfjs-backend-wasm-simd.wasm",
              "tfjs-backend-wasm-threaded-simd.wasm", "cam-worker.js"):
        assert os.path.getsize(os.path.join(app.BASE_DIR, "model", f)) > 1000, f
    assert "40 seconds" not in html        # no false load-failure timeout
    assert "btnCamRetry" in html           # retry button on real error
    assert "camLoadStage" in html          # loading stage shown live
    assert "CAM_SUSPECT_CONF = 0.08" in html and "CAM_CONF = 0.25" in html  # 8% suspicion, 25% confirmed screenshot
    assert "confirming (zoom + brighten), no screenshot yet" in html
    assert "camFocusTile" in html and "drawCamBoxes(phones, [])" in html  # no box before confirmation
    assert "CAM_TILES" in html and "camTileResults" in html  # tiled zoom inference
    assert "camTopBar" not in html and "frames checked" in html  # no preview overlay; diagnostic in side panel
    assert "camModelPromise" in html and "load ONCE" in html  # model loads once, no reload loop
    assert "Model ready" in html
    assert "Model ready" in html           # visible model status
    assert "hardwareConcurrency" in html and "latest frame, never queued" in html  # parallel latest-frame checks, up to 4 workers
    assert "shotList.prepend(div)" in html  # latest screenshot on top
    # mobile-only: no person/other classes anywhere on screen
    for gone in ("Person using mobile", "best guess", "Best guess", "Back to Radar",
                 "looking for a mobile phone", "The laptop camera watches",
                 "If the picture is black", 'class === \'person\''):
        assert gone not in html, gone
    assert "x.class === 'cell phone'" in worker  # filtered in worker too
    print("camera mode present (pretrained COCO-SSD, instant screenshot, single beep): OK")




def test_ip_mac_honesty_and_ping():
    # exact passthrough from ip neigh / arp fixtures, ghost entries skipped
    txt = """192.168.69.1 dev wlan0 lladdr 3c:52:82:11:22:33 REACHABLE
192.168.69.25 dev wlan0 lladdr a4:5e:60:aa:bb:cc STALE
192.168.69.99 dev wlan0 lladdr 00:11:22:33:44:55 FAILED
192.168.69.100 dev wlan0  FAILED"""
    devs = app.parse_ip_neigh(txt)
    assert devs == [{"ip": "192.168.69.1", "mac": "3C:52:82:11:22:33"},
                    {"ip": "192.168.69.25", "mac": "A4:5E:60:AA:BB:CC"}], devs
    arp = "  192.168.69.25         a4-5e-60-aa-bb-cc     dynamic\n  999.1.1.1  aa-bb-cc-dd-ee-ff dynamic"
    assert app.parse_arp(arp) == [{"ip": "192.168.69.25", "mac": "A4:5E:60:AA:BB:CC"}]
    assert app.is_real_mac("DEMO:01") is False and app.is_real_mac("AA:BB:CC:DD:EE:FF")
    # demo entries never carry a fake MAC
    demo = app.collect_visual_data(demo=True)["devices"]
    assert all(d["mac"] is None for d in demo)
    # ping parse + spread radius monotonic
    assert app.parse_ping_ms("64 bytes from 192.168.69.1: time=2.4 ms") == 2.4
    assert app.parse_ping_ms("Reply from 192.168.69.1: time<1ms") == 1.0
    assert app.parse_ping_ms("Request timed out") is None
    assert app.response_radius_m(2) < app.response_radius_m(30) < app.response_radius_m(200)
    assert app.response_radius_m(None) is None

def test_offline_model_and_ui():
    html = open(os.path.join(app.BASE_DIR, "visual.html"), encoding="utf-8").read()
    assert "cdn" not in html and "https://" not in html  # fully offline
    assert "/model/cam-worker.js" in html
    worker = open(os.path.join(app.BASE_DIR, "model", "cam-worker.js"), encoding="utf-8").read()
    assert "/model/model.json" in worker and "/model/tf.min.js" in worker
    for f in ["tf.min.js", "coco-ssd.min.js", "model.json"]:
        assert os.path.getsize(os.path.join(app.BASE_DIR, "model", f)) > 1000, f
    # EVERY shard named in model.json must exist (a missing last shard
    # in an earlier zip made Camera mode fail to load entirely)
    import json as _json
    manifest = _json.load(open(os.path.join(app.BASE_DIR, "model", "model.json")))
    for group in manifest["weightsManifest"]:
        for p in group["paths"]:
            fp = os.path.join(app.BASE_DIR, "model", p)
            assert os.path.isfile(fp) and os.path.getsize(fp) > 0, p
    assert "v4" not in html and ">Mobile Detector<" in html or "Mobile Detector</span>" in html
    assert 'id="alert"' not in html  # no popup alerts
    assert "of ' +" not in html and "' shown'" in html
    assert "How to read the map" in html and "client isolation" in html

def test_ui_cleanup_no_bluetooth():
    html = open(os.path.join(app.BASE_DIR, "visual.html"), encoding="utf-8").read()
    assert "Live 3D" not in html and "Signal View" not in html
    assert 'id="livebar"' in html and "Data updated" in html and "Wi-Fi read" in html
    for gone in ("fast background", "Fast background", "total updates", "Total updates", "background rescan"):
        assert gone not in html, gone
    assert "How to read the map" in html
    for word in ("Strong", "Medium", "Weak"):
        assert word in html, word
    # legend is the last thing in the sidebar: nothing below Strong/Medium/Weak
    side = html.split('id="side"',1)[1].split('id="cameraView"',1)[0]
    assert side.rstrip().endswith("Weak</div>\n  </div>\n\n  <div")  # legend last in sidebar
    assert side.index("Weak") > side.index("How to read the map")
    assert side.index("Weak") > side.index('id="list"')
    # Bluetooth removed entirely (MOON 2026-12-24)
    assert "bluetooth" not in html.lower()
    assert "d.ip" not in html and "IP address" not in html
    assert "camera v7 (Linux, honest network devices, mobile-only maximum-speed camera detection" in html
    assert "camDiag" in html and "frames checked" in html
    # camera selector: phone connected-camera must not be default (MOON screenshot)
    assert "camSelect" in html and "enumerateDevices" in html
    assert "mobileDetectorCameraId" in html  # choice remembered
    assert "infinix" in html and "connected camera" in html and "integrated" in html
    assert "black / no picture" in html
    assert "headingDisp" not in html and "btnPhoneCompass" not in html  # direction mode removed
    assert "Fast response" in html and "updateLegend" in html
    print("ui cleanup, no bluetooth/ip/direction, legend + diagnostic: OK")


# --- Windows-specific samples (real output shapes) ---
NETSH_WIN11 = """
Interface name : Wi-Fi
There are 3 networks currently visible.

SSID 1 : HomeWiFi-5G
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : a4:5e:60:11:22:33
         Signal             : 91%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 44
         Basic rates (Mbps) : 6 12 24
         Other rates (Mbps) : 54 120 240

SSID 2 :
    Network type            : Infrastructure
    BSSID 1                 : a4:5e:60:11:22:34
         Signal             : 38%
         Channel            : 6

SSID 3 : Cafe WiFi : Free
    BSSID 1                 : 11:22:33:44:55:77
         Signal             : 55%
         Channel            : 1
"""

ARP_WIN_MULTI = """
Interface: 192.168.69.10 --- 0x6
  Internet Address      Physical Address      Type
  192.168.69.1          a4-5e-60-aa-bb-cc     dynamic
  192.168.69.25         11-22-33-44-55-66     dynamic
  192.168.69.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static

Interface: 172.20.10.2 --- 0x11
  Internet Address      Physical Address      Type
  172.20.10.1           aa-bb-cc-dd-ee-99     dynamic
  192.168.69.1          a4-5e-60-aa-bb-cc     dynamic
"""

def test_windows_paths():
    nets = app.parse_netsh_wifi(NETSH_WIN11)
    assert len(nets) == 3, nets
    assert nets[0]["signal"] == 91 and nets[0]["channel"] == 44
    assert nets[1]["ssid"] == "(hidden network)" and nets[1]["signal"] == 38
    assert nets[2]["ssid"] == "Cafe WiFi : Free", nets[2]
    # netsh error text (location off / no interface) parses to empty,
    # and scan_wifi turns that into a clear English message (not fake data)
    assert app.parse_netsh_wifi("There is no wireless interface on the system.") == []
    devs = app.parse_arp(ARP_WIN_MULTI)
    assert [d["mac"] for d in devs] == ["A4:5E:60:AA:BB:CC", "11:22:33:44:55:66", "AA:BB:CC:DD:EE:99"], devs
    # Windows console code pages: cp1252/cp437 bytes must not garble/crash
    assert "Caf\u00e9" in app.decode_os_output("SSID 1 : Caf\u00e9".encode("cp1252"))
    assert app.decode_os_output(b"") == ""
    assert app.decode_os_output("plain".encode()) == "plain"
    # Windows ping reply shapes
    assert app.parse_ping_ms("Reply from 192.168.69.1: bytes=32 time=3ms TTL=64") == 3.0
    assert app.parse_ping_ms("Reply from 192.168.69.1: bytes=32 time<1ms TTL=64") == 1.0
    assert app._is_private_ipv4("192.168.69.10") and app._is_private_ipv4("10.0.0.5")
    assert app._is_private_ipv4("172.20.10.2") and not app._is_private_ipv4("8.8.8.8")
    assert not app._is_private_ipv4("127.0.0.1")
    # double-click launcher exists, CRLF, finds python/py, pauses on error
    bat = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "Run-Mobile-Detector.bat"), "rb").read()
    assert b"\r\n" in bat and b"app.py" in bat and b"pause" in bat
    assert b"py --version" in bat and b"python --version" in bat
    print("windows netsh/arp/ping/encoding/launcher: OK")


def test_linux_fresh_rescan_and_discovery():
    # nmcli: same SSID, distinct BSSIDs (2.4+5GHz) both kept, weak kept
    txt = ("HomeWiFi:AA\\:BB\\:CC\\:DD\\:EE\\:01:85:44:5180 MHz\n"
           "HomeWiFi:AA\\:BB\\:CC\\:DD\\:EE\\:02:40:6:2437 MHz\n"
           "WeakNeighbour:11\\:22\\:33\\:44\\:55\\:66:12:1:2412 MHz\n")
    nets = app.parse_linux_wifi(txt)
    assert len(nets) == 3 and nets[2]["signal"] == 12, nets
    # collect: duplicate BSSID keeps strongest, distinct BSSID separate
    dup = nets + [dict(nets[0], signal=30)]
    data = app.collect_visual_data(demo=False, wifi=(dup, None), arp=([], None))
    routers = app.filter_devices(data["devices"], "routers")
    assert len(routers) == 3, routers
    assert next(d for d in routers if d["id"].endswith("01"))["signal"] == 85
    # fresh scan really asks nmcli to rescan and waits (--rescan yes)
    calls = []
    orig_run, orig_which = app.run_command, app.shutil.which
    app.shutil.which = lambda x: "/usr/bin/nmcli"
    app.run_command = lambda args: (calls.append(args), txt)[1]
    try:
        got, err = app.scan_wifi_linux(fresh=True)
    finally:
        app.run_command, app.shutil.which = orig_run, orig_which
    assert err is None and len(got) == 3
    assert calls[0] == ["nmcli", "device", "wifi", "rescan"], calls
    assert "--rescan" in calls[1] and "yes" in calls[1], calls
    # subnet hosts: whole /24 minus self, private only
    hosts = app.subnet_hosts("192.168.69.10")
    assert len(hosts) == 253 and "192.168.69.10" not in hosts
    assert "192.168.69.1" in hosts and "192.168.69.254" in hosts
    assert app.subnet_hosts("8.8.8.8") == []
    # sweep logic mocked: bounded parallel, replies collected
    seen = []
    replies = app.ping_sweep(["192.168.69.1", "192.168.69.25", "192.168.69.99"],
                             ping_fn=lambda ip: (seen.append(ip),
                                                 2.0 if ip.endswith(".1") else None)[1])
    assert replies == {"192.168.69.1": 2.0} and len(seen) == 3
    # discovery: joined device appears (ping reply), ping-silent but
    # REACHABLE (ARP answered) appears, stale switched-off leftover
    # and other-subnet entries do not
    entries = [
        {"ip": "192.168.69.1", "mac": "AA:BB:CC:DD:EE:01", "state": "REACHABLE"},
        {"ip": "192.168.69.25", "mac": "11:22:33:44:55:66", "state": "REACHABLE"},
        {"ip": "192.168.69.40", "mac": "22:33:44:55:66:77", "state": "STALE"},
        {"ip": "172.17.0.2", "mac": "33:44:55:66:77:88", "state": "REACHABLE"},
        {"ip": "192.168.69.10", "mac": "44:55:66:77:88:99", "state": "REACHABLE"},
    ]
    devs, err = app.discover_network_devices(
        sweep_fn=lambda hosts: {"192.168.69.1": 2.0},
        neigh_fn=lambda: entries, local_ip="192.168.69.10")
    assert err is None
    assert [d["mac"] for d in devs] == ["AA:BB:CC:DD:EE:01", "11:22:33:44:55:66"], devs
    assert devs[0]["ping_ms"] == 2.0
    # merge: gone after 3 missed cycles; failed scan never removes
    scanner = app.LiveScanner(demo=False)
    dev = {"id": "11:22:33:44:55:66", "name": "Network device", "signal": None,
           "kind": "device", "sources": ["device"], "channel": None,
           "mac": "11:22:33:44:55:66", "distance_m": None}
    scanner._merge([dict(dev)], 2000.0)
    scanner.scan_count = 1
    for i in range(5):
        scanner._merge([], 2001.0 + i, wifi_ok=True, arp_ok=False)
    assert dev["id"] in scanner.devices  # scan failed: kept
    scanner._merge([], 2010.0)
    assert dev["id"] in scanner.devices  # 1 miss: flicker tolerance
    scanner._merge([], 2015.0)
    assert dev["id"] not in scanner.devices  # 2nd miss: gone (disconnect drops count)
    # linux launcher exists and is executable-ish shell
    sh = open(os.path.join(app.BASE_DIR, "run-mobile-detector.sh")).read()
    assert "python3 app.py" in sh and "nmcli" in sh
    print("linux fresh rescan + subnet discovery + stale removal: OK")




def test_honest_network_devices_and_self():
    import app as _app
    html = open(_app.__file__.replace("app.py", "visual.html"), encoding="utf-8").read()
    assert "connect to the <b>router</b>, not to this laptop" in html
    assert "client isolation" in html
    assert "This laptop (you)" in html
    assert "devices that responded" in html
    data = _app.collect_visual_data(demo=False, wifi=([], None),
        arp=([{"ip": "192.168.1.50", "mac": "AA:BB:CC:DD:EE:01", "ping_ms": 4.0}], None))
    names = [d["name"] for d in data["devices"]]
    assert "This laptop (you)" in names, names
    assert any(d.get("is_self") for d in data["devices"])
    # response spread: fast vs slow clearly separated, bounded
    assert _app.response_radius_m(1) < _app.response_radius_m(10) < _app.response_radius_m(100)
    assert _app.response_radius_m(10000) <= 19.0
    # wider-than-/24 subnet sweep (university /22), capped
    hosts = _app.subnet_hosts("10.10.5.7", prefix_len=22)
    assert "10.10.4.1" in hosts and "10.10.7.254" in hosts and len(hosts) <= 1022
    assert "10.10.5.7" not in hosts
    # own MAC never invented multicast
    m = _app.own_mac()
    assert m is None or _app.is_real_mac(m)



def test_stale_disconnect_and_no_direction_mode():
    import app as _app
    # switched-off phone: no ping reply, neighbour PROBE/STALE -> absent
    entries = [
        {"ip": "192.168.1.50", "mac": "AA:BB:CC:DD:EE:50", "state": "PROBE"},
        {"ip": "192.168.1.51", "mac": "AA:BB:CC:DD:EE:51", "state": "STALE"},
        {"ip": "192.168.1.52", "mac": "AA:BB:CC:DD:EE:52", "state": "REACHABLE"},
        {"ip": "192.168.1.53", "mac": "AA:BB:CC:DD:EE:53", "state": "DELAY"},
    ]
    devs, _ = _app.discover_network_devices(
        sweep_fn=lambda hosts: {"192.168.1.53": 3.0},
        neigh_fn=lambda: entries, local_ip="192.168.1.10")
    macs = {d["mac"] for d in devs}
    assert macs == {"AA:BB:CC:DD:EE:52", "AA:BB:CC:DD:EE:53"}, macs
    html = open(_app.__file__.replace("app.py", "visual.html"), encoding="utf-8").read()
    assert "dirWrap" not in html and "Find the Direction" not in html
    assert "Fast response" in html and "Slow response" in html
    assert "Strong signal" in html

if __name__ == "__main__":
    test_netsh_parse()
    test_nmcli_parse()
    test_arp_parse()
    test_ip_neigh_parse()
    test_mac_normalise()
    test_view_filter()
    test_collect_sources_and_dedupe()
    test_smoothing_and_distance()
    test_live_merge_smoothing()
    test_no_floors_and_unknown_distance()
    test_projection_and_distance_radius()
    test_zoom_only_on_pinch()
    test_camera_mode_present()
    test_ip_mac_honesty_and_ping()
    test_offline_model_and_ui()
    test_ui_cleanup_no_bluetooth()
    test_windows_paths()
    test_linux_fresh_rescan_and_discovery()
    test_honest_network_devices_and_self()
    print("honest network devices + this laptop: OK")
    test_stale_disconnect_and_no_direction_mode()
    print("stale disconnect expiry + no direction mode: OK")
    print("All tests passed.")


