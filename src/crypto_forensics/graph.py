"""
Transaction flow graph construction.

Builds a directed graph of fund flow between Bitcoin addresses by walking
outward (and/or backward) from a seed address through confirmed
transactions, via breadth-first traversal bounded by depth and a
per-level fan-out cap (so a hop that lands on an exchange's hot wallet
with thousands of neighbours doesn't explode the graph).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Literal

import networkx as nx

from .api_client import BlockchainAPIError, EsploraClient

SATS_PER_BTC = 100_000_000
Direction = Literal["forward", "backward", "both"]


@dataclass
class TraceStats:
    addresses_visited: int = 0
    transactions_visited: int = 0
    api_errors: list[str] = field(default_factory=list)


def _btc(sats: int) -> float:
    return sats / SATS_PER_BTC


def build_flow_graph(
    client: EsploraClient,
    seed_address: str,
    depth: int = 2,
    direction: Direction = "forward",
    max_addresses_per_hop: int = 15,
    max_total_addresses: int = 400,
) -> tuple[nx.MultiDiGraph, TraceStats]:
    """Breadth-first trace of fund flow starting at ``seed_address``.

    Returns a ``networkx.MultiDiGraph`` whose nodes are addresses and whose
    edges represent a transaction moving value from one address to another
    (edge attrs: ``txid``, ``value_btc``, ``block_time``). Multiple edges
    between the same pair of addresses (separate transactions) are kept as
    parallel edges.
    """
    graph = nx.MultiDiGraph()
    stats = TraceStats()

    graph.add_node(seed_address, hop=0, role="seed")
    frontier = [(seed_address, 0)]
    seen_addresses = {seed_address}
    seen_txids: set[str] = set()

    while frontier:
        address, hop = frontier.pop(0)
        if hop >= depth or len(seen_addresses) >= max_total_addresses:
            continue

        try:
            txs = client.all_address_txs(address)
        except BlockchainAPIError as exc:
            stats.api_errors.append(f"{address}: {exc}")
            continue

        next_hop_addresses: list[str] = []

        for tx in txs:
            txid = tx.get("txid")
            if not txid or txid in seen_txids:
                continue
            seen_txids.add(txid)
            stats.transactions_visited += 1
            block_time = (tx.get("status") or {}).get("block_time")

            vins = tx.get("vin", [])
            vouts = tx.get("vout", [])
            input_addrs = {
                v["prevout"]["scriptpubkey_address"]
                for v in vins
                if v.get("prevout") and v["prevout"].get("scriptpubkey_address")
            }
            output_entries = [
                (v["scriptpubkey_address"], v.get("value", 0))
                for v in vouts
                if v.get("scriptpubkey_address")
            ]

            address_is_input = address in input_addrs

            if direction in ("forward", "both") and address_is_input:
                # Funds leaving `address` to each output in this tx.
                for out_addr, value_sats in output_entries:
                    if out_addr == address:
                        continue  # change back to self, not a hop
                    graph.add_edge(
                        address,
                        out_addr,
                        txid=txid,
                        value_btc=_btc(value_sats),
                        block_time=block_time,
                    )
                    if out_addr not in seen_addresses:
                        seen_addresses.add(out_addr)
                        graph.add_node(out_addr, hop=hop + 1, role="descendant")
                        next_hop_addresses.append(out_addr)

            if direction in ("backward", "both") and not address_is_input:
                # Funds arriving at `address` from each distinct input.
                for in_addr in input_addrs:
                    matching_value = next(
                        (val for a, val in output_entries if a == address), 0
                    )
                    graph.add_edge(
                        in_addr,
                        address,
                        txid=txid,
                        value_btc=_btc(matching_value),
                        block_time=block_time,
                    )
                    if in_addr not in seen_addresses:
                        seen_addresses.add(in_addr)
                        graph.add_node(in_addr, hop=hop + 1, role="ancestor")
                        next_hop_addresses.append(in_addr)

            if len(next_hop_addresses) >= max_addresses_per_hop:
                break

        for addr in next_hop_addresses[:max_addresses_per_hop]:
            frontier.append((addr, hop + 1))

    stats.addresses_visited = graph.number_of_nodes()
    return graph, stats


def transactions_touching_address(graph: nx.MultiDiGraph, address: str) -> Iterable[dict]:
    """All edges (transactions) incident to ``address`` in the built graph."""
    for u, v, data in graph.in_edges(address, data=True):
        yield {"from": u, "to": v, **data}
    for u, v, data in graph.out_edges(address, data=True):
        yield {"from": u, "to": v, **data}
