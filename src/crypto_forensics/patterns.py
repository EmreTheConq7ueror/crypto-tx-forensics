"""
Obfuscation pattern detection.

Two patterns are specifically worth flagging to an investigator because
they are the two most common techniques used to break a naive flow trace:

* **Peel chains** -- a large balance is moved through a long sequence of
  one-input/two-output "hops", splitting off ("peeling") a small amount
  at each step (often to pay a merchant/exchange) while the bulk of the
  value keeps moving forward. Classic laundering/structuring pattern.
* **CoinJoin-style mixing** -- many participants' inputs are combined into
  one transaction with several equal-value outputs, so which input funded
  which output becomes ambiguous. Used by legitimate privacy tools
  (Wasabi, JoinMarket, Whirlpool) *and* by criminals laundering funds, so
  it is reported as a pattern, not an automatic verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import networkx as nx

SATS_PER_BTC = 100_000_000


@dataclass
class CoinJoinMatch:
    txid: str
    num_inputs: int
    num_outputs: int
    equal_output_value_btc: float
    equal_output_count: int


@dataclass
class PeelChainMatch:
    addresses: list[str] = field(default_factory=list)
    txids: list[str] = field(default_factory=list)
    peeled_amounts_btc: list[float] = field(default_factory=list)
    starting_value_btc: float = 0.0
    ending_value_btc: float = 0.0

    @property
    def length(self) -> int:
        return len(self.txids)


def detect_coinjoin_transactions(
    transactions: list[dict],
    min_inputs: int = 5,
    min_equal_outputs: int = 3,
) -> list[CoinJoinMatch]:
    """Scan raw transactions for a CoinJoin/equal-output-mixing shape."""
    matches: list[CoinJoinMatch] = []
    for tx in transactions:
        vins = tx.get("vin", [])
        vouts = tx.get("vout", [])
        if len(vins) < min_inputs or not vouts:
            continue
        values = [v.get("value", 0) for v in vouts]
        most_common_value = max(set(values), key=values.count)
        equal_count = values.count(most_common_value)
        if equal_count >= min_equal_outputs and most_common_value > 0:
            matches.append(
                CoinJoinMatch(
                    txid=tx.get("txid", "?"),
                    num_inputs=len(vins),
                    num_outputs=len(vouts),
                    equal_output_value_btc=most_common_value / SATS_PER_BTC,
                    equal_output_count=equal_count,
                )
            )
    return matches


def detect_peel_chains(
    graph: nx.MultiDiGraph,
    start_address: str,
    max_hops: int = 25,
    min_chain_length: int = 3,
) -> list[PeelChainMatch]:
    """Walk forward from ``start_address`` following the *largest* outgoing
    edge at each hop, treating any other (smaller) outgoing edges from the
    same transaction as a "peel". A run of >= ``min_chain_length`` such
    hops is reported as a peel chain.

    This only inspects the structure already present in ``graph`` (built by
    :func:`crypto_forensics.graph.build_flow_graph` with
    ``direction="forward"``), so it performs no additional network calls.
    """
    chains: list[PeelChainMatch] = []
    current = PeelChainMatch(addresses=[start_address])
    node = start_address
    visited_in_chain = {start_address}

    for _ in range(max_hops):
        out_edges = list(graph.out_edges(node, data=True, keys=True))
        if not out_edges:
            break

        # Group parallel edges by txid so we see one "transaction event"
        # at a time, even if networkx stores it as several edges.
        by_tx: dict[str, list[tuple]] = {}
        for u, v, key, data in out_edges:
            by_tx.setdefault(data.get("txid", key), []).append((v, data))

        best_txid, best_outputs = max(
            by_tx.items(), key=lambda kv: sum(d["value_btc"] for _, d in kv[1])
        )
        if len(best_outputs) < 2:
            # Simple pass-through, not a peel (no split); stop this chain,
            # it may just be a single forwarding hop.
            break

        best_outputs.sort(key=lambda vd: vd[1]["value_btc"], reverse=True)
        (main_addr, main_data), *peels = best_outputs
        if main_addr in visited_in_chain:
            break

        if not current.txids:
            current.starting_value_btc = sum(d["value_btc"] for _, d in best_outputs)

        current.txids.append(best_txid)
        current.addresses.append(main_addr)
        current.peeled_amounts_btc.append(sum(d["value_btc"] for _, d in peels))
        current.ending_value_btc = main_data["value_btc"]

        visited_in_chain.add(main_addr)
        node = main_addr

    if current.length >= min_chain_length:
        chains.append(current)
    return chains
