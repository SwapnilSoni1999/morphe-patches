"""Offline contracts for GSMArena parsing and reproducible catalogue generation."""
import json
from pathlib import Path
import tempfile
import unittest
import gsmarena as scraper

URL = "https://www.gsmarena.com/google_pixel_9_pro-13218.php"
# Reduced technical fields from the source URL, not a complete copyrighted page.
FIXTURE = b'''<h1 class="section nobor">Google Pixel 9 Pro</h1>
<td data-spec="status">Available. Released 2024, September 09</td>
<td data-spec="year">2024, August 13</td>
<td data-spec="os">Android 14, upgradable to Android 17</td>
<td data-spec="chipset">Google Tensor G4 (4 nm)</td>
<td data-spec="cpu">Octa-core (1x3.1 GHz Cortex-X4 &amp; 3x2.6 GHz Cortex-A720)</td>
<td data-spec="displaysize">6.3 inches, 96.3 cm<sup>2</sup></td>
<td data-spec="displayresolution">1280 x 2856 pixels, 20:9 ratio (~495 ppi density)</td>
<td data-spec="internalmemory">128GB 16GB RAM, 256GB 16GB RAM, 1TB 16GB RAM</td>'''


class ScraperTests(unittest.TestCase):
    def normalize(self, content=FIXTURE):
        return scraper.normalize(content, URL, "Google", "2026-12-26T00:00:00Z")

    def test_current_and_old_markup_preserve_real_memory_pairs(self):
        for content in (FIXTURE, FIXTURE.replace(b'class="section nobor"', b'data-spec="modelname"')):
            result = self.normalize(content)
            self.assertEqual("Google Pixel 9 Pro", result["name"])
            self.assertEqual({"storage_gb": 128, "ram_gb": 16}, result["selected_memory"])
            self.assertEqual(1280, result["reporting"]["width_px"])
            self.assertEqual(495, result["reporting"]["xdpi"])
            self.assertEqual(500, result["reporting"]["density_dpi"])
            self.assertEqual("pixel_9_pro", result["reporting"]["device"])
            self.assertEqual("UP1A.240813.001", result["reporting"]["build_id"])

    def test_numeric_core_counts_are_not_assumed_to_be_eight(self):
        result = self.normalize(FIXTURE.replace(b"Octa-core", b"7-core"))
        self.assertEqual(7, result["reporting"]["processors"])

    def test_unreleased_non_android_and_ambiguous_chipsets_are_rejected(self):
        for old, new in ((b"Available.", b"Coming soon."), (b"Android 14", b"iOS 18"),
                         (b"Google Tensor G4 (4 nm)", b"Qualcomm Snapdragon<br>Exynos 2200")):
            with self.assertRaises(ValueError):
                self.normalize(FIXTURE.replace(old, new))

    def test_parenthesized_phone_urls_and_non_product_links(self):
        links = scraper.discover(b'''<a href="nothing_phone_(3)-13974.php">phone</a>
            <a href="nothing_phone_3-review-3000.php">review</a>
            <a href="google_pixel_watch_4-14088.php">watch</a>
            <a href="google_pixel_tablet-11905.php">tablet</a>''')
        self.assertEqual([scraper.ORIGIN + "nothing_phone_(3)-13974.php"], links)
        for bad in ("https://example.com/device.php", "https://user@www.gsmarena.com/device.php", "../outside.php"):
            with self.assertRaises(ValueError):
                scraper.source_url(bad)

    def test_robots_rules_and_offline_cache_are_enforced(self):
        with tempfile.TemporaryDirectory() as root:
            cache = Path(root)
            (cache / "robots.txt.html").write_text("User-agent: *\nDisallow: /blocked.php\n")
            fetcher = scraper.Fetcher(cache, offline=True)
            with self.assertRaises(RuntimeError):
                fetcher.get(scraper.ORIGIN + "blocked.php")
            with self.assertRaises(FileNotFoundError):
                fetcher.get(URL)

    def test_incomplete_crawl_does_not_replace_existing_catalogue(self):
        with tempfile.TemporaryDirectory() as root:
            cache = Path(root)
            (cache / "robots.txt.html").write_text("User-agent: *\nAllow: /\n")
            for name in scraper.BRANDS.values():
                (cache / (name + ".html")).write_text("<html></html>")
            output = cache / "devices.json"
            output.write_text("previous catalogue")
            with self.assertRaises(RuntimeError):
                scraper.refresh(cache, output, offline=True)
            self.assertEqual("previous catalogue", output.read_text())

    def test_checked_in_catalogue_and_java_generation(self):
        catalog_path = Path(scraper.__file__).parent / "devices.json"
        catalog = json.loads(catalog_path.read_text())
        scraper.validate_catalog(catalog)
        self.assertGreaterEqual(len(catalog["devices"]), 50)
        for device in catalog["devices"]:
            self.assertEqual(device["selected_memory"]["ram_gb"] * 1024 ** 3,
                             device["reporting"]["ram_bytes"])
        with tempfile.TemporaryDirectory() as root:
            first, second = Path(root) / "one.java", Path(root) / "two.java"
            scraper.export_java(catalog_path, "privacy", first)
            scraper.export_java(catalog_path, "privacy", second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            repo = catalog_path.parent.parent.parent
            targets = [
                ("privacy", repo / "patches/src/privacy/DeviceCatalog.java"),
                ("app.morphe.extension.reddit.patches.banevasion",
                 repo / "extensions/reddit/src/main/java/app/morphe/extension/reddit/patches/banevasion/DeviceCatalog.java"),
            ]
            for package, target in targets:
                if target.is_file():
                    scraper.export_java(catalog_path, package, first)
                    self.assertEqual(first.read_bytes(), target.read_bytes(), "Regenerate the checked-in Java catalogue")


if __name__ == "__main__":
    unittest.main()
