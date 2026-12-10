"""
Blockchain data client.

Wraps the public, key-free Blockstream Esplora REST API
(https://github.com/Blockstream/esplora/blob/master/API.md) for Bitcoin
mainnet. No API key or wallet credentials are required or ever requested.

A lightweight on-disk JSON cache avoids hammering the public endpoint while
iterating/testing, and keeps repeated investigations fast.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import requests

DEFAULT_BASE_URL = "https://blockstream.info/api"
USER_AGENT = "crypto-forensics-toolkit/0.1 (+https://github.com/)"


class BlockchainAPIError(RuntimeError):
    """Raised when the upstream blockchain explorer API cannot be reached
    or returns an unexpected response."""


class EsploraClient:
    """Thin, cached HTTP client for a Blockstream-Esplora-compatible API.

    Parameters
    ----------
    base_url:
        Root of the Esplora REST API. Defaults to the public Blockstream
        mainnet instance. Point this at a self-hosted Esplora instance to
        avoid any third-party dependency.
    cache_dir:
        Directory used to cache raw JSON responses between runs. Pass
        ``None`` to disable caching entirely.
    timeout:
        Per-request timeout in seconds.
    rate_limit_delay:
        Minimum delay (seconds) enforced between outgoing requests, to be a
        good citizen toward the free public API.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        cache_dir: str | Path | None = ".cache/esplora",
        timeout: float = 15.0,
        rate_limit_delay: float = 0.35,
        session: requests.Session | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.cache_dir = Path(cache_dir) if cache_dir else None
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.rate_limit_delay = rate_limit_delay
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", USER_AGENT)
        self._last_request_ts = 0.0

    # -- low level -----------------------------------------------------
    def _cache_path(self, endpoint: str) -> Path | None:
        if not self.cache_dir:
            return None
        # Truncated hash: full sha256 hex (64 chars) can push a deeply
        # nested project path past Windows' legacy 260-character MAX_PATH
        # limit. 16 hex chars (64 bits) is still effectively collision-free
        # for a local disk cache.
        key = hashlib.sha256(endpoint.encode()).hexdigest()[:16]
        return self.cache_dir / f"{key}.json"

    def _get(self, endpoint: str) -> Any:
        cache_path = self._cache_path(endpoint)
        if cache_path and cache_path.exists():
            return json.loads(cache_path.read_text(encoding="utf-8"))

        elapsed = time.monotonic() - self._last_request_ts
        if elapsed < self.rate_limit_delay:
            time.sleep(self.rate_limit_delay - elapsed)

        url = f"{self.base_url}{endpoint}"
        try:
            resp = self.session.get(url, timeout=self.timeout)
            self._last_request_ts = time.monotonic()
        except requests.RequestException as exc:
            raise BlockchainAPIError(f"Request to {url} failed: {exc}") from exc

        if resp.status_code == 404:
            raise BlockchainAPIError(f"Not found: {endpoint}")
        if not resp.ok:
            raise BlockchainAPIError(
                f"Upstream API error {resp.status_code} for {endpoint}: {resp.text[:200]}"
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise BlockchainAPIError(f"Non-JSON response for {endpoint}") from exc

        if cache_path:
            cache_path.write_text(json.dumps(data), encoding="utf-8")
        return data

    # -- public API ------------------------------------------------------
    def address_info(self, address: str) -> dict:
        """Summary stats (tx count, funded/spent totals) for an address."""
        return self._get(f"/address/{address}")

    def address_txs(self, address: str, last_seen_txid: str | None = None) -> list[dict]:
        """Up to 25 confirmed transactions touching ``address``, newest first.

        Pass ``last_seen_txid`` to page further back in history.
        """
        suffix = f"/chain/{last_seen_txid}" if last_seen_txid else ""
        return self._get(f"/address/{address}/txs{suffix}")

    def all_address_txs(self, address: str, max_pages: int = 8) -> list[dict]:
        """Paginate through an address's confirmed transaction history."""
        txs: list[dict] = []
        last_txid = None
        for _ in range(max_pages):
            page = self.address_txs(address, last_txid)
            if not page:
                break
            txs.extend(page)
            last_txid = page[-1]["txid"]
            if len(page) < 25:
                break
        return txs

    def tx(self, txid: str) -> dict:
        """Full transaction detail (vin/vout, status) for ``txid``."""
        return self._get(f"/tx/{txid}")
