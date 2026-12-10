from __future__ import annotations

import pytest


def make_tx(txid, inputs, outputs, block_time=1_700_000_000):
    """Build a minimal Esplora-shaped transaction dict.

    ``inputs``: list of address strings.
    ``outputs``: list of (address, value_sats) tuples.
    """
    return {
        "txid": txid,
        "vin": [{"prevout": {"scriptpubkey_address": a}} for a in inputs],
        "vout": [{"scriptpubkey_address": a, "value": v} for a, v in outputs],
        "status": {"confirmed": True, "block_time": block_time},
    }


@pytest.fixture
def make_transaction():
    return make_tx
