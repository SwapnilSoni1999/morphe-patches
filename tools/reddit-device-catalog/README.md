# GSMArena device catalogue

The checked-in catalogue contains 60 distinct Android phones from Google, Samsung,
Motorola, Xiaomi, OnePlus, Nothing, Sony and Asus. The scraper, JSON format and Java
template are shared with the standalone patch's `patches/device_catalog` directory.
Both builds embed the same data; the installed app never contacts GSMArena.

`devices.json` records each phone's source URL, retrieval time, source HTML SHA-256,
selected retail RAM/storage pairing, extracted technical fields and generated reporting
values. It contains specifications only, without reviews, images or marketing copy.

The scraper accepts available Android phones with a single chipset configuration,
known CPU count, supported screen dimensions and an explicit RAM/storage pairing.
Watches, tablets, foldables, unreleased phones and ambiguous regional chipset variants
are excluded. An incomplete run never replaces an existing catalogue with fewer than
the requested devices. URL and model IDs must be unique.

## Refresh and generate

Python 3.10+ and its standard library are sufficient. Requests are sequential, at
least two seconds apart, checked against `robots.txt`, and cached. HTTP errors stop
the crawl; it does not bypass challenges, rotate proxies or retry rate limits.
Use a new `--cache` directory to fetch updated specifications instead of reusing
previously downloaded pages. `--offline` restricts a refresh to an existing cache.

From the Morphe repository root:

```sh
python3 tools/reddit-device-catalog/gsmarena.py refresh --count 60
python3 tools/reddit-device-catalog/gsmarena.py export \
  --package app.morphe.extension.reddit.patches.banevasion \
  --output extensions/reddit/src/main/java/app/morphe/extension/reddit/patches/banevasion/DeviceCatalog.java
python3 -m unittest discover -s tools/reddit-device-catalog -v
```

From the standalone workspace root:

```sh
python3 patches/device_catalog/gsmarena.py refresh --count 60
python3 patches/device_catalog/gsmarena.py export \
  --package privacy --output patches/src/privacy/DeviceCatalog.java
python3 -m unittest discover -s patches/device_catalog -v
python3 patches/build_helpers.py
python3 patches/verify.py
```

To keep both builds identical, copy `devices.json` between the two scraper folders
and run each export command. Exporting and building use the checked-in JSON and
Java source, with no network access. Commit the regenerated Java alongside the JSON.
The tests detect a stale generated catalogue.

## What is sourced and what is synthetic

GSMArena supplies retail model names, chipset, CPU topology, OS version, physical
screen resolution/PPI and memory configurations. These are not exact Android
`Build.MODEL`, `Build.DEVICE`, `Build.BOARD`, firmware fingerprints or bootloader
identifiers. Build IDs are generated from the OS family and announcement date;
codenames are normalized retail model names. These fields, bootloader (`unknown`),
logical density, usable volume capacity, media performance class and build timestamp
are synthetic reporting defaults. They must not be presented as
verified stock firmware. Other synthetic signals, such as sensor samples and locale,
continue to use the patch's existing generation rules.

The first listed supported RAM/storage pair is retained as one configuration.
Physical PPI remains separate from derived Android densityDpi. Advertised RAM uses
GiB units, and a synthetic usable-volume estimate is seven eighths of storage.
The announcement date supplies a synthetic build-time anchor, not a firmware date.
Neither the catalogue nor the patch establishes server-side ban avoidance.

## Saved profiles

New installations select uniformly from all catalogue entries and save a complete
version-2 snapshot with its source ID and catalogue digest. Later catalogue edits,
reordering or removal do not change that installation's device values. Uninstalling
or clearing app data generates a new selection; restarts and updates reuse it.

Original version-1 profiles retain their exact Pixel 6, Pixel 7 or Pixel 7 Pro
values and random identifiers. They are read without rewriting or migrating the
record. Existing users who want a catalogue selection must explicitly clear app data,
which signs them out. The storage directory remains `synthetic-fingerprint-v1` so
upgrades can find those existing records; the record's `version` identifies its format.
Older patch builds do not recognize version-2 records.
