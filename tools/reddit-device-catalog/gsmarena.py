#!/usr/bin/env python3
"""Fetch GSMArena phone specifications and generate the offline Android catalogue.

Standard library only. Technical facts retain their source URL/hash. Android build
identities and reporting defaults are explicitly synthetic, not GSMArena facts.
"""
import argparse
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen
from urllib.robotparser import RobotFileParser

ROOT = Path(__file__).resolve().parent
ORIGIN = "https://www.gsmarena.com/"
USER_AGENT = "RedditDeviceCatalog/1.0 (+https://github.com/SwapnilSoni1999/morphe-patches)"
BRANDS = {
    "Google": "google-phones-107.php",
    "Samsung": "samsung-phones-9.php",
    "Motorola": "motorola-phones-4.php",
    "Xiaomi": "xiaomi-phones-80.php",
    "OnePlus": "oneplus-phones-95.php",
    "Nothing": "nothing-phones-128.php",
    "Sony": "sony-phones-7.php",
    "Asus": "asus-phones-46.php",
}
SPEC_FIELDS = {
    "modelname", "os", "chipset", "cpu", "internalmemory", "displaysize",
    "displayresolution", "status", "year", "models", "sensors", "gpu",
}
API_LEVELS = {"10": 29, "11": 30, "12": 31, "12L": 32, "13": 33,
              "14": 34, "15": 35, "16": 36, "17": 37}
KEYS = [
    "id", "source_url", "manufacturer", "brand", "model", "device", "hardware",
    "soc_manufacturer", "soc_model", "release", "sdk_int", "build_id", "incremental",
    "bootloader", "build_time", "width_px", "height_px", "density_dpi", "xdpi",
    "ydpi", "ram_bytes", "disk_bytes", "processors", "media_performance_class",
]


def source_url(value):
    if ".." in urlsplit(value).path:
        raise ValueError(f"Not an allowed GSMArena specification URL: {value}")
    url = urljoin(ORIGIN, value)
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.netloc != "www.gsmarena.com"
            or parts.query or parts.fragment or ".." in parts.path
            or not re.fullmatch(r"/[a-z0-9_()+\-]+\.(?:php|txt)", parts.path)):
        raise ValueError(f"Not an allowed GSMArena specification URL: {value}")
    return url


class SpecsParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.specs = {}
        self.links = []
        self.field = None
        self.container = None
        self.parts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        if attrs.get("data-spec") in SPEC_FIELDS:
            self.field, self.container, self.parts = attrs["data-spec"], tag, []
        elif tag == "h1" and not self.field:
            self.field, self.container, self.parts = "modelname", tag, []
        elif tag == "br" and self.field:
            self.parts.append(" / ")

    def handle_data(self, data):
        if self.field:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if self.field and tag == self.container:
            self.specs[self.field] = re.sub(r"\s+", " ", "".join(self.parts)).strip()
            self.field = self.container = None


def parse_html(data):
    parser = SpecsParser()
    parser.feed(data.decode("utf-8"))
    return parser


def discover(data):
    """Only product pages, never reviews, news, watches, tablets or foldables."""
    return list(dict.fromkeys(
        source_url(link) for link in parse_html(data).links
        if re.fullmatch(r"[a-z0-9_()+]+_[a-z0-9_()+]+-\d+\.php", link)
        and not re.search(r"(?:^|_)(?:watch\d*|tablet|tab\d*|pad\d*|fold\d*|flip\d*)(?:_|-)", link)
    ))


def normalize(data, url, manufacturer, retrieved_at):
    specs = parse_html(data).specs
    name = specs.get("modelname", "")
    if not name.casefold().startswith(manufacturer.casefold() + " "):
        raise ValueError("device belongs to a different manufacturer")
    if not specs.get("status", "").startswith("Available."):
        raise ValueError("not an available device")
    os = re.search(r"^Android (\d+(?:L)?)\b", specs.get("os", ""))
    if not os or os[1] not in API_LEVELS:
        raise ValueError("unsupported or non-Android operating system")
    resolution = re.search(r"(\d+)\s*x\s*(\d+) pixels.*?~?(\d+) ppi", specs.get("displayresolution", ""))
    diagonal = re.search(r"([\d.]+) inches", specs.get("displaysize", ""))
    if not resolution or not diagonal or not 4.5 <= float(diagonal[1]) <= 7.1:
        raise ValueError("not a supported phone display")
    width, height, ppi = map(int, resolution.groups())
    if not (480 <= width <= 2160 and width < height <= 4000 and 200 <= ppi <= 900):
        raise ValueError("unsupported display dimensions")
    memory = re.findall(r"(\d+)(GB|TB)\s+(\d+)GB RAM", specs.get("internalmemory", ""))
    choices = [(int(storage) * (1024 if unit == "TB" else 1), int(ram))
               for storage, unit, ram in memory if 4 <= int(ram) <= 32]
    choices = [choice for choice in choices if 64 <= choice[0] <= 2048]
    if not choices:
        raise ValueError("no unambiguous RAM/storage configuration")
    storage, ram = choices[0]  # Preserve one actual pairing; never mix SKU specifications.
    chipset = specs.get("chipset", "")
    cpu = specs.get("cpu", "")
    if not chipset or " / " in chipset or " / " in cpu:
        raise ValueError("regional chipset variants require a reviewed configuration")
    cores = next((count for word, count in (("Octa-core", 8), ("Nona-core", 9),
                 ("Deca-core", 10), ("Hexa-core", 6), ("Quad-core", 4)) if cpu.startswith(word)), None)
    if cores is None:
        numeric_cores = re.match(r"(\d+)-core\b", cpu)
        if numeric_cores and 4 <= int(numeric_cores[1]) <= 10:
            cores = int(numeric_cores[1])
        else:
            raise ValueError("unrecognized CPU topology")
    soc_vendor = next((vendor for pattern, vendor in (
        ("Qualcomm", "Qualcomm"), ("Snapdragon", "Qualcomm"), ("Mediatek", "MediaTek"),
        ("MediaTek", "MediaTek"), ("Exynos", "Samsung"), ("Tensor", "Google"),
        ("Unisoc", "Unisoc")) if pattern in chipset), None)
    if soc_vendor is None:
        raise ValueError("unknown chipset manufacturer")
    model = re.sub(r"^" + re.escape(manufacturer) + r"\s+", "", name, flags=re.I)
    if not model or any("|" in value for value in specs.values()):
        raise ValueError("invalid model/specification text")
    phone_id = re.search(r"-(\d+)\.php$", source_url(url))[1]
    announced = re.match(r"(\d{4}), ([A-Za-z]+)(?: (\d{1,2}))?", specs.get("year", ""))
    if not announced:
        raise ValueError("missing announcement date")
    build_date = datetime.strptime(f"{announced[1]} {announced[2]} {announced[3] or '01'}", "%Y %B %d").replace(tzinfo=timezone.utc)
    if build_date >= datetime.now(timezone.utc):
        raise ValueError("future announcement date")
    # These are transparent synthetic reporting defaults, not extracted Android properties.
    device = re.sub(r"[^a-z0-9]+", "_", model.casefold()).strip("_")
    sdk = API_LEVELS[os[1]]
    build_family = {"10": "Q", "11": "R", "12": "S", "12L": "S", "13": "T",
                    "14": "U", "15": "A", "16": "B", "17": "C"}[os[1]]
    row = {
        "id": "gsmarena-" + phone_id, "source_url": source_url(url),
        "manufacturer": manufacturer, "brand": manufacturer.lower(), "model": model,
        "device": device, "hardware": device, "soc_manufacturer": soc_vendor,
        "soc_model": re.sub(r"\s*\(\d+ nm\)$", "", chipset), "release": os[1],
        "sdk_int": sdk, "build_id": f"{build_family}P1A.{build_date:%y%m%d}.001",
        "incremental": phone_id, "bootloader": "unknown", "build_time": int(build_date.timestamp() * 1000),
        "width_px": width, "height_px": height,
        # GSMArena's physical PPI is distinct from Android's logical densityDpi.
        "density_dpi": max(160, int(ppi / 20 + 0.5) * 20), "xdpi": ppi, "ydpi": ppi,
        "ram_bytes": ram * 1024 ** 3,
        "disk_bytes": storage * 1024 ** 3 * 7 // 8,
        "processors": cores, "media_performance_class": 0,
    }
    return {"id": row["id"], "name": name, "manufacturer": manufacturer,
            "source_url": source_url(url), "source_sha256": hashlib.sha256(data).hexdigest(),
            "retrieved_at": retrieved_at, "specs": specs,
            "selected_memory": {"storage_gb": storage, "ram_gb": ram}, "reporting": row}


class Fetcher:
    def __init__(self, cache, delay=2.0, offline=False):
        self.cache, self.delay, self.offline = Path(cache), max(2.0, delay), offline
        self.last_request = 0.0
        self.cache.mkdir(parents=True, exist_ok=True)
        self.robots = RobotFileParser()
        self.robots.parse(self.get(ORIGIN + "robots.txt", check_robots=False).decode().splitlines())

    def get(self, url, check_robots=True):
        url = source_url(url)
        if check_robots and not self.robots.can_fetch(USER_AGENT, url):
            raise RuntimeError(f"robots.txt disallows {url}")
        target = self.cache / (urlsplit(url).path.lstrip("/") + ".html")
        if target.is_file():
            return target.read_bytes()
        if self.offline:
            raise FileNotFoundError(f"Uncached page: {url}")
        time.sleep(max(0, self.delay - (time.monotonic() - self.last_request)))
        self.last_request = time.monotonic()
        try:
            with urlopen(Request(url, headers={"User-Agent": USER_AGENT}), timeout=30) as response:
                data = response.read(2_000_001)
                if len(data) > 2_000_000:
                    raise RuntimeError(f"Oversized response: {url}")
        except HTTPError as error:
            # Stop on access/rate-limit errors. Never rotate proxies or evade a challenge.
            raise RuntimeError(f"GSMArena returned HTTP {error.code}; cache kept, crawl stopped") from error
        target.write_bytes(data)
        return data


def refresh(cache, output, count=50, delay=2.0, offline=False):
    if count < 50:
        raise ValueError("At least 50 devices are required")
    fetcher = Fetcher(cache, delay, offline)
    queues = {brand: discover(fetcher.get(ORIGIN + path)) for brand, path in BRANDS.items()}
    devices, skipped, visited = [], [], set()
    while any(queues.values()) and len(devices) < count:
        for brand, queue in queues.items():
            if not queue or len(devices) >= count:
                continue
            url = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)
            try:
                data = fetcher.get(url)
            except FileNotFoundError:
                skipped.append({"url": url, "reason": "not cached"})
                continue
            stamp = datetime.fromtimestamp((Path(cache) / (urlsplit(url).path.lstrip("/") + ".html")).stat().st_mtime, timezone.utc).isoformat()
            try:
                device = normalize(data, url, brand, stamp)
                if any(old["name"].casefold() == device["name"].casefold() for old in devices):
                    raise ValueError("model already represented")
                devices.append(device)
                print(f"{len(devices):02d}/{count} {devices[-1]['name']}", flush=True)
            except ValueError as error:
                skipped.append({"url": url, "reason": str(error)})
    if len(devices) < count:
        rejection_file = Path(cache) / "rejections.json"
        rejection_file.write_text(json.dumps(skipped, indent=2) + "\n")
        raise RuntimeError(f"Only {len(devices)} valid devices; existing catalogue was not replaced. See {rejection_file}")
    catalog = {"schema_version": 1, "source": "GSMArena", "device_count": len(devices),
               "generated_at": datetime.now(timezone.utc).isoformat(),
               "notes": "Retail hardware specifications are sourced. Build IDs, fingerprints, codenames, bootloader, logical density, volume size and build timestamp are synthetic defaults, not measured Android properties. Existing installations retain their complete saved snapshot.",
               "devices": devices, "skipped": skipped}
    validate_catalog(catalog)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".pending")
    temporary.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n")
    temporary.replace(output)
    return catalog


def validate_catalog(catalog):
    devices = catalog["devices"]
    if catalog["schema_version"] != 1 or len(devices) < 50 or catalog["device_count"] != len(devices):
        raise ValueError("Invalid catalogue version or device count")
    if len({device["id"] for device in devices}) != len(devices):
        raise ValueError("Duplicate device IDs")
    if len({device["name"].casefold() for device in devices}) != len(devices):
        raise ValueError("Duplicate device models")
    for device in devices:
        source_url(device["source_url"])
        row = device["reporting"]
        if set(row) != set(KEYS) or device["id"] != row["id"]:
            raise ValueError("Invalid reporting row")
        if not re.fullmatch(r"[0-9a-f]{64}", device["source_sha256"]):
            raise ValueError("Missing source hash")
        if any("|" in str(value) or "\n" in str(value) for value in row.values()):
            raise ValueError("Invalid reporting value")


def export_java(catalog_path, package, output):
    if not re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*", package):
        raise ValueError("Invalid Java package")
    data = Path(catalog_path).read_bytes()
    catalog = json.loads(data)
    validate_catalog(catalog)
    rows = ["|".join(str(device["reporting"][key]) for key in KEYS) for device in catalog["devices"]]
    template = (ROOT / "DeviceCatalog.java.template").read_text()
    source = template.replace("@PACKAGE@", package).replace("@DIGEST@", hashlib.sha256(data).hexdigest())
    source = source.replace("@KEYS@", ", ".join(json.dumps(key) for key in KEYS))
    source = source.replace("@ROWS@", ",\n".join("        " + json.dumps(row, ensure_ascii=True) for row in rows))
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(source)
    print(f"Generated {output}: {len(rows)} source-backed phone profiles")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    crawl = sub.add_parser("refresh")
    crawl.add_argument("--cache", type=Path, default=ROOT / "cache")
    crawl.add_argument("--output", type=Path, default=ROOT / "devices.json")
    crawl.add_argument("--count", type=int, default=50)
    crawl.add_argument("--delay", type=float, default=2.0)
    crawl.add_argument("--offline", action="store_true")
    export = sub.add_parser("export")
    export.add_argument("--catalog", type=Path, default=ROOT / "devices.json")
    export.add_argument("--package", required=True)
    export.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "refresh":
        refresh(args.cache, args.output, args.count, args.delay, args.offline)
    else:
        export_java(args.catalog, args.package, args.output)


if __name__ == "__main__":
    main()
