"""
OFAC sanctions screening.

Loads the bundled snapshot of digital-currency addresses extracted from
the U.S. Treasury's public Specially Designated Nationals (SDN) list
(see ``data/ofac_digital_currency_addresses.json`` and
``scripts/update_sanctions_list.py``) and checks addresses against it.

This is the same underlying data exchanges and VASPs screen against for
OFAC compliance (31 C.F.R. Part 501 / sanctions programs). A hit here is
a *direct designation match* -- it does not by itself prove indirect
exposure; combine with :mod:`crypto_forensics.graph` to check whether a
traced address is N hops away from a designated one.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_SANCTIONS_PATH = (
    Path(__file__).resolve().parent.parent.parent / "data" / "ofac_digital_currency_addresses.json"
)


@dataclass(frozen=True)
class SanctionsHit:
    address: str
    currency: str
    entity_id: str
    entity_name: str | None
    programs: tuple[str, ...]
    lists: tuple[str, ...]


class SanctionsScreener:
    """In-memory lookup of addresses against the OFAC SDN digital-currency
    address list."""

    def __init__(self, records: list[dict] | None = None) -> None:
        self._by_address: dict[str, SanctionsHit] = {}
        for rec in records or []:
            addr = rec["address"].strip().lower()
            self._by_address[addr] = SanctionsHit(
                address=rec["address"],
                currency=rec.get("currency", "?"),
                entity_id=str(rec.get("entity_id", "")),
                entity_name=rec.get("entity_name"),
                programs=tuple(rec.get("programs", [])),
                lists=tuple(rec.get("lists", [])),
            )

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_SANCTIONS_PATH) -> "SanctionsScreener":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(
                f"Sanctions dataset not found at {path}. Run "
                "scripts/update_sanctions_list.py to fetch it from OFAC."
            )
        records = json.loads(path.read_text(encoding="utf-8"))
        return cls(records)

    def __len__(self) -> int:
        return len(self._by_address)

    def check(self, address: str) -> SanctionsHit | None:
        """Return the matching :class:`SanctionsHit` if ``address`` is a
        directly designated OFAC address, else ``None``."""
        return self._by_address.get(address.strip().lower())

    def check_many(self, addresses: list[str]) -> dict[str, SanctionsHit]:
        hits = {}
        for addr in addresses:
            hit = self.check(addr)
            if hit:
                hits[addr] = hit
        return hits
