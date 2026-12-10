# crypto-forensics

**Open-source Bitcoin transaction forensics toolkit** — trace fund flow,
cluster addresses, detect obfuscation patterns (mixers, peel chains),
screen against the U.S. Treasury OFAC sanctions list, and get a
transparent, point-by-point risk score with an interactive report.

> Built for AML / compliance research and blockchain-analytics education.
> Read-only: this tool never holds funds, never signs a transaction, and
> never needs a wallet or API key.

![risk level badge](https://img.shields.io/badge/risk_levels-LOW%20%7C%20MEDIUM%20%7C%20HIGH%20%7C%20CRITICAL-blue)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

---

## Why this exists

Exchanges, custodians, and payment processors are legally required (FATF
Travel Rule, MiCA in the EU, BSA/OFAC rules in the US) to know whether
funds moving through their platform touch a sanctioned entity or a
known laundering pattern before they can process a transaction. The
core techniques that power that compliance workflow — the
common-input-ownership heuristic, peel-chain detection, CoinJoin
fingerprinting, and sanctions-list screening — are well documented in
the literature but rarely available as a single, readable, open
implementation. This project is that implementation.

## What it does

```
crypto-forensics investigate <address> --depth 2 --direction forward
```

1. **Traces fund flow** outward (or backward) from a seed address through
   confirmed Bitcoin transactions, up to N hops, using the public
   Blockstream Esplora API (no key required).
2. **Clusters addresses** that were spent together in the same
   transaction — the classic *common-input-ownership* heuristic — while
   explicitly excluding CoinJoin-shaped transactions, where that
   heuristic is known to break down.
3. **Detects obfuscation patterns**:
   - *Peel chains*: a balance moved through a long sequence of
     one-input/two-output hops, splitting off a small amount each time.
   - *CoinJoin / mixer rounds*: many inputs combined into one
     transaction with several equal-value outputs.
4. **Screens every address** in the traced graph against a real snapshot
   of the OFAC Specially Designated Nationals (SDN) list's digital
   currency addresses (1,000+ addresses across BTC, ETH, USDT, TRX, and
   more — see [`data/`](data/)), both as a direct hit and as *N-hop
   indirect exposure*.
5. **Scores risk 0–100** with a fully transparent breakdown — every point
   traces back to a named, explained finding (see
   [`src/crypto_forensics/risk.py`](src/crypto_forensics/risk.py)).
6. **Renders a self-contained HTML report** with an interactive
   fund-flow graph, the risk breakdown, and every pattern match found —
   see the [sample report](docs/sample_report.html) (generated against a
   real OFAC-sanctioned address, [SDN entity #24003](https://sanctionssearch.ofac.treas.gov/)).

A slide deck walking through the architecture, each detection technique,
and the real-data demo is in [`docs/presentation.pptx`](docs/presentation.pptx).

## Quickstart

```bash
git clone https://github.com/EmreTheConq7ueror/crypto-tx-forensics.git
cd crypto-tx-forensics
pip install -e ".[dev]"

# Full investigation -> interactive HTML report
crypto-forensics investigate 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa --depth 2 -o report.html --open-browser

# Quick one-shot sanctions check, no tracing
crypto-forensics screen 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
```

## Architecture

```
┌─────────────────┐   ┌──────────────┐   ┌───────────────────┐
│  api_client.py   │──▶│   graph.py   │──▶│  clustering.py     │
│ Esplora REST API │   │ BFS flow     │   │ patterns.py        │
│ + on-disk cache  │   │ trace graph  │   │ (co-spend/CoinJoin/│
└─────────────────┘   └──────┬───────┘   │  peel chains)      │
                              │           └─────────┬──────────┘
                              ▼                     ▼
                       ┌─────────────┐      ┌───────────────┐
                       │ sanctions.py │─────▶│    risk.py    │
                       │ OFAC SDN     │      │ 0-100 score   │
                       │ screening    │      │ + findings    │
                       └─────────────┘      └───────┬────────┘
                                                     ▼
                                            ┌─────────────────┐
                                            │   report.py     │
                                            │ interactive HTML│
                                            └─────────────────┘
```

| Module | Responsibility |
|---|---|
| [`api_client.py`](src/crypto_forensics/api_client.py) | Cached HTTP client for a Blockstream-Esplora-compatible REST API. |
| [`graph.py`](src/crypto_forensics/graph.py) | Breadth-first trace of fund flow into a `networkx.MultiDiGraph`. |
| [`clustering.py`](src/crypto_forensics/clustering.py) | Common-input-ownership clustering (union-find), CoinJoin-aware. |
| [`patterns.py`](src/crypto_forensics/patterns.py) | Peel-chain and CoinJoin/mixer pattern detectors. |
| [`sanctions.py`](src/crypto_forensics/sanctions.py) | OFAC SDN digital-currency-address screening. |
| [`risk.py`](src/crypto_forensics/risk.py) | Transparent, additive 0–100 risk scorer. |
| [`report.py`](src/crypto_forensics/report.py) | Self-contained interactive HTML report generator. |
| [`cli.py`](src/crypto_forensics/cli.py) | `investigate` / `screen` commands (Click + Rich). |

## The sanctions dataset is real, not a mock

[`data/ofac_digital_currency_addresses.json`](data/ofac_digital_currency_addresses.json)
is extracted directly from the U.S. Treasury's public SDN Enhanced XML
export (the same feed behind
[sanctionssearch.ofac.treas.gov](https://sanctionssearch.ofac.treas.gov/)) —
**not** a hand-made or synthetic sample. Refresh it anytime with:

```bash
python scripts/update_sanctions_list.py
```

This re-downloads the live SDN list and re-extracts every
`Digital Currency Address - *` feature (BTC, ETH, LTC, XMR, TRX, USDT,
and more), so the dataset stays current as OFAC adds and removes
designations.

## Risk scoring, explained

Every score is the sum of named, independently explainable findings —
there is no hidden model:

| Signal | Points | Why |
|---|---:|---|
| Direct OFAC SDN match | +100 | Address is itself a designated entity. |
| Sanctioned address 1 hop away | +55 | One transaction away from a designated entity. |
| Sanctioned address 2 hops away | +30 | Two transactions removed. |
| Sanctioned address 3+ hops away | +15 | Distant but still traceable exposure. |
| CoinJoin/mixer round touched | +20 each | Funds passed through an equal-output mixing transaction. |
| Peel chain detected | +15 + (2 × hop count, capped) | Structuring/laundering-shaped fund movement. |
| Large common-ownership cluster | +10 | Address belongs to a cluster of 5+ co-spent addresses (exchange/service scale). |

`LOW` (0–19) · `MEDIUM` (20–49) · `HIGH` (50–79) · `CRITICAL` (80–100)

## Testing

```bash
pytest
```

25 unit tests cover clustering (incl. CoinJoin exclusion), pattern
detection, sanctions screening, risk scoring, and graph construction —
all against fixture data, with **zero live network calls** in the test
suite. The pipeline has additionally been run end-to-end against the
live Blockstream API and the live OFAC dataset (see
[`docs/sample_report.html`](docs/sample_report.html)).

## Limitations & responsible use

- Clustering and pattern detection are **heuristics**, not proof of
  ownership or criminal conduct. CoinJoin transactions are specifically
  designed to defeat the common-input heuristic, and this tool
  acknowledges that rather than silently clustering through it.
- A risk score is a **prioritization signal for human review**, not a
  legal or compliance determination. Always have a qualified analyst
  review any CRITICAL/HIGH finding before acting on it.
- Only screens against **published, public** sanctions data snapshotted
  at the time `update_sanctions_list.py` was last run — always refresh
  before using this for anything that matters.
- Currently Bitcoin-only (the Esplora API surface); the sanctions
  dataset itself already covers multiple chains for future expansion.

## License

MIT — see [LICENSE](LICENSE).
