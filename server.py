#!/usr/bin/env python3
"""Bonnetjes scannen — scant via het netwerk op een HP-printer (eSCL/AirScan)
en zet het resultaat als PDF direct in de gekozen map.

Werkt op Windows en macOS. Alleen de Python-standaardbibliotheek.
Start: python3 server.py   (opent http://127.0.0.1:8765 in de browser)
"""
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_NAME = "Bonnetjes scannen"
PORT = 8765
IS_WINDOWS = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
FROZEN = getattr(sys, "frozen", False)

# Waar index.html staat (in een .exe zit die in een tijdelijke uitpakmap).
RESOURCE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def data_dir():
    if not FROZEN:
        return os.path.dirname(os.path.abspath(__file__))
    if IS_WINDOWS:
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    elif IS_MAC:
        base = os.path.expanduser("~/Library/Application Support")
    else:
        base = os.path.expanduser("~/.config")
    path = os.path.join(base, APP_NAME)
    os.makedirs(path, exist_ok=True)
    return path


CONFIG_PATH = os.path.join(data_dir(), "config.json")
DEFAULT_CONFIG = {"scanner_url": "", "scanner_name": "", "destinations": [], "resolution": 300}

# Stop vanzelf als de pagina een tijd dicht is (er is geen venster om af te sluiten).
IDLE_EXIT_SECONDS = 180

state_lock = threading.Lock()
scan_lock = threading.Lock()
dialog_lock = threading.Lock()
last_scan = {"path": None}
last_seen = {"t": time.time()}


def log(*args):
    if sys.stdout:  # in een venster-loze .exe is er geen console
        try:
            print(*args, flush=True)
        except Exception:
            pass


# ---------------------------------------------------------------- config

def load_config():
    if not os.path.exists(CONFIG_PATH):
        save_config(DEFAULT_CONFIG)
    with open(CONFIG_PATH, encoding="utf-8") as f:
        cfg = json.load(f)
    for k, v in DEFAULT_CONFIG.items():
        cfg.setdefault(k, v)
    return cfg


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CONFIG_PATH)


# ---------------------------------------------------------------- printers zoeken (mDNS)

SERVICES = ["_uscans._tcp.local", "_uscan._tcp.local"]


def _dns_name(data, off):
    labels, jumped, end = [], False, None
    for _ in range(64):
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((n & 0x3F) << 8) | data[off + 1]
            jumped = True
            continue
        labels.append(data[off + 1:off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def _dns_query(names, qtype):
    q = struct.pack(">HHHHHH", 0, 0, len(names), 0, 0, 0)
    for name in names:
        for part in name.rstrip(".").split("."):
            b = part.encode("utf-8")
            q += bytes([len(b)]) + b
        q += b"\x00" + struct.pack(">HH", qtype, 0x8001)  # QU-bit: antwoord direct naar ons
    return q


def _parse_records(data):
    _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    off = 12
    for _ in range(qd):
        _, off = _dns_name(data, off)
        off += 4
    recs = []
    for _ in range(an + ns + ar):
        name, off = _dns_name(data, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rd = data[off:off + rdlen]
        if rtype == 12:  # PTR
            recs.append(("PTR", name, _dns_name(data, off)[0]))
        elif rtype == 33:  # SRV
            port = struct.unpack(">H", rd[4:6])[0]
            recs.append(("SRV", name, (_dns_name(data, off + 6)[0], port)))
        elif rtype == 1 and rdlen == 4:  # A
            recs.append(("A", name, socket.inet_ntoa(rd)))
        off += rdlen
    return recs


def discover_scanners(timeout=2.5):
    """Zoekt scanners (eSCL/AirScan) op het lokale netwerk. Geeft [{name, url}] terug."""
    ptr, srv, addr, src_ip = {}, {}, {}, {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.bind(("", 0))
        sock.settimeout(0.3)
        sock.sendto(_dns_query(SERVICES, 12), ("224.0.0.251", 5353))
        end = time.time() + timeout
        asked_a = set()
        while time.time() < end:
            try:
                data, src = sock.recvfrom(9000)
            except socket.timeout:
                missing = [t for t, _ in srv.values() if t not in addr and t not in asked_a]
                if missing:  # adressen die niet meekwamen los opvragen
                    asked_a.update(missing)
                    sock.sendto(_dns_query(missing, 1), ("224.0.0.251", 5353))
                continue
            try:
                for kind, name, val in _parse_records(data):
                    if kind == "PTR" and name.lower().rstrip(".") in SERVICES:
                        ptr[val] = name.lower()
                        src_ip.setdefault(val, src[0])
                    elif kind == "SRV":
                        srv[name] = val
                        src_ip.setdefault(name, src[0])
                    elif kind == "A":
                        addr[name] = val
            except Exception:
                continue
    finally:
        sock.close()

    found = {}
    for inst, service in ptr.items():
        if inst not in srv:
            continue
        target, port = srv[inst]
        ip = addr.get(target) or src_ip.get(inst)
        if not ip:
            continue
        secure = service.startswith("_uscans")
        default_port = 443 if secure else 80
        url = ("https://" if secure else "http://") + ip + ("" if port == default_port else f":{port}")
        label = inst.split("._", 1)[0].replace("\\032", " ")
        if label not in found or secure:  # beveiligde variant heeft voorkeur
            found[label] = {"name": label, "url": url}
    return sorted(found.values(), key=lambda f: f["name"].lower())


# ---------------------------------------------------------------- scanner (eSCL)

class ScanError(Exception):
    pass


# Printers gebruiken een eigen (zelfondertekend) certificaat op het lokale netwerk.
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def http(method, url, data=None, headers=None, timeout=30):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    return urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX)


def scanner_status(base):
    if not base:
        return {"online": False, "state": "NotConfigured", "adf_loaded": False}
    try:
        with http("GET", base + "/eSCL/ScannerStatus", timeout=5) as r:
            xml = r.read().decode("utf-8", "replace")
        st = re.search(r"<pwg:State>(\w+)</pwg:State>", xml)
        adf = re.search(r"<scan:AdfState>(\w+)</scan:AdfState>", xml)
        return {
            "online": True,
            "state": st.group(1) if st else "Unknown",
            "adf_loaded": bool(adf and adf.group(1) == "ScannerAdfLoaded"),
        }
    except Exception:
        return {"online": False, "state": "Offline", "adf_loaded": False}


def ensure_scanner(cfg):
    """Geeft een werkend scanneradres terug. Reageert het opgeslagen adres niet (bijvoorbeeld
    omdat de printer een ander IP-adres kreeg), dan wordt dezelfde printer opnieuw gezocht.
    Is er nog niets gekozen en staat er precies één printer op het netwerk, dan wordt die gekozen."""
    base = cfg.get("scanner_url")
    if base and scanner_status(base)["online"]:
        return base
    found = discover_scanners()
    name = cfg.get("scanner_name")
    pick = next((f for f in found if f["name"] == name), None)
    if pick is None and not base and len(found) == 1:
        pick = found[0]
    if pick:
        with state_lock:
            c = load_config()
            c["scanner_url"], c["scanner_name"] = pick["url"], pick["name"]
            save_config(c)
        return pick["url"]
    return base


def max_area(base, source):
    """Max breedte/hoogte (in 1/300 inch) voor de gekozen invoer."""
    try:
        with http("GET", base + "/eSCL/ScannerCapabilities", timeout=10) as r:
            xml = r.read().decode("utf-8", "replace")
        block = "Adf" if source == "Feeder" else "Platen"
        m = re.search(r"<scan:%s>(.*?)</scan:%s>" % (block, block), xml, re.S)
        part = m.group(1) if m else xml
        w = int(re.search(r"<scan:MaxWidth>(\d+)", part).group(1))
        h = int(re.search(r"<scan:MaxHeight>(\d+)", part).group(1))
        if source == "Feeder":
            h = min(h, 3508)  # A4-lengte; langer geeft lege pagina's
        return w, h
    except Exception:
        return 2480, 3508  # A4


def scan_images(base, source, color, resolution):
    """Start een scanjob en geeft een lijst met JPEG-bytes terug (één per pagina)."""
    w, h = max_area(base, source)
    color_mode = {"kleur": "RGB24", "grijs": "Grayscale8"}.get(color, "Grayscale8")
    body = f"""<?xml version="1.0" encoding="UTF-8"?>
<scan:ScanSettings xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03" xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm">
  <pwg:Version>2.6</pwg:Version>
  <pwg:ScanRegions>
    <pwg:ScanRegion>
      <pwg:ContentRegionUnits>escl:ThreeHundredthsOfInches</pwg:ContentRegionUnits>
      <pwg:XOffset>0</pwg:XOffset>
      <pwg:YOffset>0</pwg:YOffset>
      <pwg:Width>{w}</pwg:Width>
      <pwg:Height>{h}</pwg:Height>
    </pwg:ScanRegion>
  </pwg:ScanRegions>
  <pwg:InputSource>{source}</pwg:InputSource>
  <scan:ColorMode>{color_mode}</scan:ColorMode>
  <pwg:ContentType>Text</pwg:ContentType>
  <scan:XResolution>{resolution}</scan:XResolution>
  <scan:YResolution>{resolution}</scan:YResolution>
  <pwg:DocumentFormat>image/jpeg</pwg:DocumentFormat>
  <scan:DocumentFormatExt>image/jpeg</scan:DocumentFormatExt>
</scan:ScanSettings>""".encode("utf-8")

    location = None
    for _ in range(15):  # ~30 s: na een scan is de printer even bezig
        try:
            with http("POST", base + "/eSCL/ScanJobs", data=body,
                      headers={"Content-Type": "text/xml"}, timeout=30) as r:
                location = r.headers.get("Location")
            break
        except urllib.error.HTTPError as e:
            if e.code in (409, 503):
                if source == "Feeder" and not scanner_status(base)["adf_loaded"]:
                    raise ScanError("Er ligt niets in de documentinvoer bovenop de printer.")
                time.sleep(2)
                continue
            raise ScanError(f"De printer weigerde de scan (HTTP {e.code}).")
        except Exception:
            raise ScanError("De printer is niet bereikbaar. Staat hij aan en zit hij op hetzelfde netwerk?")
    else:
        raise ScanError("De printer blijft bezig. Probeer het zo nog eens.")

    if not location:
        raise ScanError("De printer gaf geen scanjob terug.")
    # De printer noemt zijn eigen .local-naam; die werkt niet op elke pc, dus ons adres gebruiken.
    job = base + urllib.parse.urlparse(location).path.rstrip("/")

    pages = []
    while True:
        data = None
        for _ in range(60):  # max ~2 minuten wachten per pagina
            try:
                with http("GET", job + "/NextDocument", timeout=120) as r:
                    data = r.read()
                break
            except urllib.error.HTTPError as e:
                if e.code == 404:  # geen pagina's meer
                    return pages
                if e.code == 503:  # nog bezig
                    time.sleep(2)
                    continue
                raise ScanError(f"Ophalen van de scan mislukte (HTTP {e.code}).")
            except Exception:
                time.sleep(2)
        if data is None:
            raise ScanError("De scan duurde te lang.")
        pages.append(data)
        if source == "Platen":
            return pages


# ---------------------------------------------------------------- PDF maken

SOF_MARKERS = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


def jpeg_info(data):
    """(breedte, hoogte, kleurcomponenten) uit de JPEG-header."""
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        length = struct.unpack(">H", data[i + 2:i + 4])[0]
        if marker in SOF_MARKERS:
            h, w = struct.unpack(">HH", data[i + 5:i + 9])
            return w, h, data[i + 9]
        i += 2 + length
    raise ValueError("Geen geldige JPEG")


def jpegs_to_pdf(pages, out_path, dpi):
    """Schrijft JPEG-pagina's als één PDF. De JPEG's gaan er ongewijzigd in."""
    objs = []

    def add(content):
        objs.append(content)
        return len(objs)

    catalog = add(None)
    pages_obj = add(None)
    kids = []
    for data in pages:
        w, h, comps = jpeg_info(data)
        cs = {1: b"/DeviceGray", 3: b"/DeviceRGB", 4: b"/DeviceCMYK"}.get(comps, b"/DeviceRGB")
        decode = b" /Decode [1 0 1 0 1 0 1 0]" if comps == 4 else b""
        img = add(b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s "
                  b"/BitsPerComponent 8 /Filter /DCTDecode%s /Length %d >>\nstream\n"
                  % (w, h, cs, decode, len(data)) + data + b"\nendstream")
        pw, ph = w * 72.0 / dpi, h * 72.0 / dpi
        draw = b"q %.2f 0 0 %.2f 0 0 cm /Im0 Do Q" % (pw, ph)
        content = add(b"<< /Length %d >>\nstream\n" % len(draw) + draw + b"\nendstream")
        kids.append(add(b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] "
                        b"/Resources << /XObject << /Im0 %d 0 R >> >> /Contents %d 0 R >>"
                        % (pages_obj, pw, ph, img, content)))
    objs[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_obj
    objs[pages_obj - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (
        b" ".join(b"%d 0 R" % k for k in kids), len(kids))

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % n + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offsets:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, catalog, xref)
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(out)
    os.replace(tmp, out_path)


# ---------------------------------------------------------------- bestanden en systeem

def safe_label(text):
    text = re.sub(r"[\\/:*?\"<>|\n\r\t]", " ", text or "").strip()
    return re.sub(r"\s+", " ", text)[:80].rstrip(". ")


def unique_path(folder, base_name, ext=".pdf"):
    path = os.path.join(folder, base_name + ext)
    n = 2
    while os.path.exists(path):
        path = os.path.join(folder, f"{base_name} ({n}){ext}")
        n += 1
    return path


def norm(path):
    return os.path.normcase(os.path.realpath(os.path.expanduser(path)))


def is_inside_destination(cfg, path):
    real = norm(path)
    for d in cfg["destinations"]:
        root = norm(d["path"])
        if real == root or real.startswith(root.rstrip(os.sep) + os.sep):
            return True
    return False


def pick_folder():
    """Opent het standaard map-kiesvenster van het besturingssysteem."""
    with dialog_lock:
        if IS_MAC:
            r = subprocess.run(
                ["osascript", "-e", "activate",
                 "-e", 'POSIX path of (choose folder with prompt "Kies de map voor deze bonnetjes")'],
                capture_output=True, text=True, timeout=600)
            return r.stdout.strip().rstrip("/")
        import tkinter
        from tkinter import filedialog
        root = tkinter.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        try:
            path = filedialog.askdirectory(parent=root, title="Kies de map voor deze bonnetjes")
        finally:
            root.destroy()
        return os.path.normpath(path) if path else ""


def reveal(path):
    """Toont een bestand of map in Verkenner/Finder."""
    if IS_WINDOWS:
        if os.path.isfile(path):
            subprocess.run(["explorer", "/select,", os.path.normpath(path)])
        else:
            os.startfile(path)
    elif IS_MAC:
        subprocess.run(["open", "-R", path] if os.path.isfile(path) else ["open", path])
    else:
        subprocess.run(["xdg-open", path if os.path.isdir(path) else os.path.dirname(path)])


# ---------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_bytes(self, data, ctype, code=200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, code=200):
        self.send_bytes(json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                        "application/json; charset=utf-8", code)

    def read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def same_origin(self):
        origin = self.headers.get("Origin")
        return origin is None or origin in (f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}")

    def do_GET(self):
        last_seen["t"] = time.time()
        path = self.path.split("?", 1)[0]
        if path == "/":
            with open(os.path.join(RESOURCE_DIR, "index.html"), "rb") as f:
                self.send_bytes(f.read(), "text/html; charset=utf-8")
        elif path == "/api/state":
            cfg = load_config()
            self.send_json({"destinations": cfg["destinations"], "scanner_url": cfg["scanner_url"],
                            "scanner_name": cfg["scanner_name"], "last": last_scan["path"],
                            "platform": "windows" if IS_WINDOWS else ("mac" if IS_MAC else "linux")})
        elif path == "/api/status":
            cfg = load_config()
            st = scanner_status(cfg["scanner_url"])
            st["name"] = cfg["scanner_name"]
            st["url"] = cfg["scanner_url"]
            self.send_json(st)
        elif path == "/api/last.pdf":
            p = last_scan["path"]
            if not p or not os.path.exists(p):
                self.send_error(404)
                return
            with open(p, "rb") as f:
                self.send_bytes(f.read(), "application/pdf")
        else:
            self.send_error(404)

    def do_POST(self):
        last_seen["t"] = time.time()
        if not self.same_origin():
            self.send_error(403)
            return
        try:
            body = self.read_json()
        except Exception:
            self.send_json({"error": "Ongeldig verzoek."}, 400)
            return
        route = {
            "/api/scan": self.api_scan,
            "/api/move": self.api_move,
            "/api/destinations/add": self.api_add,
            "/api/destinations/delete": self.api_delete,
            "/api/destinations/reorder": self.api_reorder,
            "/api/pick-folder": self.api_pick_folder,
            "/api/open": self.api_open,
            "/api/scanners": self.api_scanners,
            "/api/scanner": self.api_set_scanner,
        }.get(self.path)
        if not route:
            self.send_error(404)
            return
        try:
            route(body)
        except Exception as e:  # de pagina nooit laten hangen
            self.send_json({"error": f"Er ging iets mis: {e}"}, 500)

    # --- acties

    def api_scan(self, body):
        cfg = load_config()
        try:
            dest = cfg["destinations"][int(body.get("dest"))]
        except Exception:
            self.send_json({"error": "Kies eerst waar het bonnetje heen moet."}, 400)
            return
        folder = os.path.expanduser(dest["path"])
        if not os.path.isdir(folder):
            self.send_json({"error": f"De map bestaat niet (meer): {folder}"}, 400)
            return
        source = "Feeder" if body.get("source") == "invoer" else "Platen"
        if not scan_lock.acquire(blocking=False):
            self.send_json({"error": "Er loopt al een scan."}, 409)
            return
        resolution = int(cfg.get("resolution", 300))
        try:
            base = ensure_scanner(cfg)
            if not base:
                self.send_json({"error": "Er is nog geen printer gekozen. Kies er een via ‘Printer’ rechtsboven."}, 400)
                return
            pages = scan_images(base, source, body.get("color", "grijs"), resolution)
        except ScanError as e:
            self.send_json({"error": str(e)}, 502)
            return
        finally:
            scan_lock.release()
        if not pages:
            self.send_json({"error": "De printer leverde geen scan op."}, 502)
            return

        # Datum van de bon (door de gebruiker ingevuld); anders vandaag.
        bon_date = str(body.get("date") or "")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", bon_date):
            bon_date = datetime.now().strftime("%Y-%m-%d")
        name = bon_date
        label = safe_label(body.get("label"))
        if label:
            name += " " + label
        out = unique_path(folder, name)
        jpegs_to_pdf(pages, out, resolution)
        last_scan["path"] = out
        self.send_json({"files": [out], "folder": folder, "destination": dest["name"], "pages": len(pages)})

    def api_move(self, body):
        cfg = load_config()
        p = last_scan["path"]
        if not p or not os.path.exists(p):
            self.send_json({"error": "Er is geen laatste scan om te verplaatsen."}, 400)
            return
        try:
            dest = cfg["destinations"][int(body.get("dest"))]
        except Exception:
            self.send_json({"error": "Onbekende bestemming."}, 400)
            return
        folder = os.path.expanduser(dest["path"])
        stem, ext = os.path.splitext(os.path.basename(p))
        target = unique_path(folder, stem, ext)
        shutil.move(p, target)
        last_scan["path"] = target
        self.send_json({"files": [target], "folder": folder, "destination": dest["name"]})

    def api_add(self, body):
        name = (body.get("name") or "").strip()
        path = os.path.expanduser((body.get("path") or "").strip())
        if not name or not path:
            self.send_json({"error": "Geef een naam en een map op."}, 400)
            return
        if not os.path.isdir(path):
            self.send_json({"error": "Die map bestaat niet."}, 400)
            return
        with state_lock:
            cfg = load_config()
            cfg["destinations"].append({"name": name[:60], "path": path})
            save_config(cfg)
        self.send_json({"destinations": cfg["destinations"]})

    def api_delete(self, body):
        with state_lock:
            cfg = load_config()
            try:
                cfg["destinations"].pop(int(body.get("index")))
            except Exception:
                self.send_json({"error": "Onbekende bestemming."}, 400)
                return
            save_config(cfg)
        self.send_json({"destinations": cfg["destinations"]})

    def api_reorder(self, body):
        with state_lock:
            cfg = load_config()
            i, d = int(body.get("index", -1)), int(body.get("delta", 0))
            j = i + d
            dl = cfg["destinations"]
            if 0 <= i < len(dl) and 0 <= j < len(dl):
                dl[i], dl[j] = dl[j], dl[i]
                save_config(cfg)
        self.send_json({"destinations": cfg["destinations"]})

    def api_pick_folder(self, body):
        try:
            self.send_json({"path": pick_folder()})
        except Exception:
            self.send_json({"path": ""})

    def api_open(self, body):
        cfg = load_config()
        path = os.path.expanduser(body.get("path") or "")
        if not path or not os.path.exists(path) or not is_inside_destination(cfg, path):
            self.send_json({"error": "Niet toegestaan."}, 403)
            return
        reveal(path)
        self.send_json({"ok": True})

    def api_scanners(self, body):
        self.send_json({"scanners": discover_scanners()})

    def api_set_scanner(self, body):
        url = (body.get("url") or "").strip().rstrip("/")
        if url and not re.match(r"^https?://", url):
            url = "https://" + url  # alleen een IP-adres of naam ingevuld
        if url and not scanner_status(url)["online"]:
            alt = "http://" + url.split("://", 1)[1]
            if alt != url and scanner_status(alt)["online"]:
                url = alt
            else:
                self.send_json({"error": "Op dat adres reageert geen scanner. Klopt het IP-adres?"}, 400)
                return
        with state_lock:
            cfg = load_config()
            cfg["scanner_url"] = url
            cfg["scanner_name"] = (body.get("name") or urllib.parse.urlparse(url).hostname or "").strip()
            save_config(cfg)
        self.send_json({"scanner_url": cfg["scanner_url"], "scanner_name": cfg["scanner_name"]})


def idle_watchdog(server):
    while True:
        time.sleep(15)
        if time.time() - last_seen["t"] > IDLE_EXIT_SECONDS and not scan_lock.locked():
            server.shutdown()
            return


def main():
    url = f"http://127.0.0.1:{PORT}/"
    load_config()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError:
        webbrowser.open(url)  # draait al: alleen de pagina openen
        return
    if "--no-browser" not in sys.argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    if "--keep-running" not in sys.argv:
        threading.Thread(target=idle_watchdog, args=(server,), daemon=True).start()
    log(f"{APP_NAME} draait op {url}  (Ctrl+C om te stoppen)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
