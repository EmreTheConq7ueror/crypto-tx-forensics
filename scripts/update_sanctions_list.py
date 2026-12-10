#!/usr/bin/env python3
"""
Refresh ``data/ofac_digital_currency_addresses.json`` from the live,
official U.S. Treasury OFAC Specially Designated Nationals (SDN) list.

This downloads the public "SDN Enhanced" XML export (no API key, no
authentication -- it's a public compliance dataset) and extracts every
"Digital Currency Address - *" feature attached to a sanctioned entity:
the identity it belongs to, which program(s) designated them, and the
address itself.

Source: https://sanctionslistservice.ofac.treas.gov/
(the same data that backs https://sanctionssearch.ofac.treas.gov/)

Usage
-----
    python scripts/update_sanctions_list.py

Run this periodically (e.g. weekly, via cron/Task Scheduler) to keep the
bundled snapshot current -- OFAC adds and removes designations on an
ongoing basis.
"""
from __future__ import annotations

import json
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

SDN_ENHANCED_URL = (
    "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/"
    "exports/SDN_ENHANCED.XML"
)
NS = "{https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ENHANCED_XML}"
OUTPUT_PATH = Path(__file__).resolve().parent.parent / "data" / "ofac_digital_currency_addresses.json"


def _tag(name: str) -> str:
    return f"{NS}{name}"


def download(url: str, dest: Path) -> None:
    print(f"Downloading {url} ...", file=sys.stderr)
    req = urllib.request.Request(url, headers={"User-Agent": "crypto-forensics-toolkit/0.1"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
        while chunk := resp.read(1 << 20):
            fh.write(chunk)
    print(f"Saved to {dest} ({dest.stat().st_size / 1e6:.1f} MB)", file=sys.stderr)


def extract_digital_currency_addresses(xml_path: Path) -> list[dict]:
    out: list[dict] = []
    entities_scanned = 0

    for _event, elem in ET.iterparse(xml_path, events=("end",)):
        if elem.tag != _tag("entity"):
            continue
        entities_scanned += 1
        entity_id = elem.get("id")

        primary_name = None
        for name in elem.findall(f"./{_tag('names')}/{_tag('name')}"):
            if name.findtext(_tag("isPrimary")) == "true":
                translations = name.findall(f"./{_tag('translations')}/{_tag('translation')}")
                primary_translation = next(
                    (t for t in translations if t.findtext(_tag("isPrimary")) == "true"),
                    translations[0] if translations else None,
                )
                if primary_translation is not None:
                    primary_name = primary_translation.findtext(_tag("formattedFullName"))
                break

        programs = [
            p.text
            for p in elem.findall(f"./{_tag('sanctionsPrograms')}/{_tag('sanctionsProgram')}")
            if p.text
        ]
        lists = [
            lst.text
            for lst in elem.findall(f"./{_tag('sanctionsLists')}/{_tag('sanctionsList')}")
            if lst.text
        ]

        for feature in elem.findall(f"./{_tag('features')}/{_tag('feature')}"):
            type_elem = feature.find(_tag("type"))
            if type_elem is None or not type_elem.text:
                continue
            if "Digital Currency Address" not in type_elem.text:
                continue
            currency = type_elem.text.split(" - ")[-1].strip()
            value = feature.findtext(_tag("value"))
            if value:
                out.append(
                    {
                        "entity_id": entity_id,
                        "entity_name": primary_name,
                        "currency": currency,
                        "address": value.strip(),
                        "programs": programs,
                        "lists": lists,
                    }
                )
        elem.clear()

    print(f"Entities scanned: {entities_scanned}", file=sys.stderr)
    print(f"Digital-currency addresses found: {len(out)}", file=sys.stderr)
    for currency, cnt in Counter(r["currency"] for r in out).most_common(15):
        print(f"  {currency}: {cnt}", file=sys.stderr)
    return out


def main() -> None:
    import argparse
    import tempfile

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--xml-source",
        type=Path,
        default=None,
        help="Use an already-downloaded SDN_ENHANCED.XML instead of fetching it.",
    )
    args = parser.parse_args()

    if args.xml_source:
        records = extract_digital_currency_addresses(args.xml_source)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "SDN_ENHANCED.XML"
            download(SDN_ENHANCED_URL, xml_path)
            records = extract_digital_currency_addresses(xml_path)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(
        json.dumps(records, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(f"Wrote {len(records)} records to {OUTPUT_PATH}", file=sys.stderr)


if __name__ == "__main__":
    main()
