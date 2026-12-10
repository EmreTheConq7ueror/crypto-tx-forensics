"""
Address clustering heuristics.

Implements the classic *common-input-ownership* heuristic used throughout
blockchain-analytics literature (Meiklejohn et al., "A Fistful of Bitcoins",
2013): to spend from several UTXOs in a single transaction, a wallet must
hold the private key for every one of those inputs, so all input addresses
of a transaction are assumed to belong to the same real-world entity.

This is a heuristic, not a proof -- CoinJoin-style transactions are
explicitly designed to defeat it (see :mod:`crypto_forensics.patterns`,
which flags those cases so they are treated differently downstream).
"""
from __future__ import annotations

from dataclasses import dataclass


class _UnionFind:
    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def find(self, item: str) -> str:
        self._parent.setdefault(item, item)
        root = item
        while self._parent[root] != root:
            root = self._parent[root]
        # path compression
        while self._parent[item] != root:
            self._parent[item], item = root, self._parent[item]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self._parent[ra] = rb

    def groups(self) -> dict[str, set[str]]:
        result: dict[str, set[str]] = {}
        for item in self._parent:
            root = self.find(item)
            result.setdefault(root, set()).add(item)
        return result


@dataclass
class ClusterResult:
    """Maps a representative cluster id to the set of addresses in it."""

    clusters: dict[str, set[str]]
    address_to_cluster: dict[str, str]

    def cluster_of(self, address: str) -> set[str]:
        cid = self.address_to_cluster.get(address)
        return self.clusters.get(cid, {address}) if cid else {address}

    def size_of(self, address: str) -> int:
        return len(self.cluster_of(address))


def cluster_by_common_input(
    transactions: list[dict],
    exclude_likely_coinjoin: bool = True,
    coinjoin_min_inputs: int = 5,
    coinjoin_min_equal_outputs: int = 3,
) -> ClusterResult:
    """Group addresses that co-appear as inputs of the same transaction.

    Parameters
    ----------
    transactions:
        Raw Esplora-style transaction dicts (as returned by
        :meth:`EsploraClient.tx`), each with a ``vin`` list whose entries
        carry ``prevout.scriptpubkey_address``.
    exclude_likely_coinjoin:
        When true, transactions that look like a CoinJoin/mixer round
        (many inputs plus several equal-value outputs) are *not* used to
        merge clusters, since the common-input heuristic is specifically
        unreliable there.
    """
    uf = _UnionFind()

    for tx in transactions:
        vins = tx.get("vin", [])
        input_addrs = [
            v["prevout"]["scriptpubkey_address"]
            for v in vins
            if v.get("prevout") and v["prevout"].get("scriptpubkey_address")
        ]
        unique_inputs = list(dict.fromkeys(input_addrs))
        if len(unique_inputs) < 2:
            continue

        if exclude_likely_coinjoin and _looks_like_coinjoin(
            tx, coinjoin_min_inputs, coinjoin_min_equal_outputs
        ):
            continue

        first = unique_inputs[0]
        for other in unique_inputs[1:]:
            uf.union(first, other)

    groups = uf.groups()
    clusters: dict[str, set[str]] = {}
    address_to_cluster: dict[str, str] = {}
    for root, members in groups.items():
        if len(members) < 2:
            continue  # singleton clusters aren't interesting
        clusters[root] = members
        for addr in members:
            address_to_cluster[addr] = root

    return ClusterResult(clusters=clusters, address_to_cluster=address_to_cluster)


def _looks_like_coinjoin(tx: dict, min_inputs: int, min_equal_outputs: int) -> bool:
    vins = tx.get("vin", [])
    vouts = tx.get("vout", [])
    if len(vins) < min_inputs:
        return False
    values = [v.get("value", 0) for v in vouts]
    if not values:
        return False
    most_common_value = max(set(values), key=values.count)
    equal_count = values.count(most_common_value)
    return equal_count >= min_equal_outputs
