"""
Risk scoring.

Combines every signal produced elsewhere in the toolkit -- direct and
indirect sanctions exposure, obfuscation patterns, and cluster size --
into a single 0-100 score with a human-readable breakdown. The weighting
is intentionally transparent (see ``SCORE_WEIGHTS`` below) rather than a
black-box model: every point on the score traces back to a specific,
named finding so an investigator can see exactly why a score was given
and challenge any part of it.

This is a *research heuristic*, not a legal determination of sanctions
violation or criminal conduct. It is meant to prioritize human review,
not replace it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import networkx as nx

from .clustering import ClusterResult
from .patterns import CoinJoinMatch, PeelChainMatch
from .sanctions import SanctionsHit, SanctionsScreener

SCORE_WEIGHTS = {
    "direct_sanctions_hit": 100,
    "indirect_sanctions_hop1": 55,
    "indirect_sanctions_hop2": 30,
    "indirect_sanctions_hop3plus": 15,
    "coinjoin_exposure": 20,
    "peel_chain_per_chain": 15,
    "peel_chain_length_bonus_per_hop": 2,
    "large_cluster": 10,
}

LEVEL_THRESHOLDS = [
    (80, "CRITICAL"),
    (50, "HIGH"),
    (20, "MEDIUM"),
    (0, "LOW"),
]


@dataclass
class RiskFinding:
    label: str
    points: int
    detail: str


@dataclass
class RiskAssessment:
    address: str
    score: int = 0
    level: str = "LOW"
    findings: list[RiskFinding] = field(default_factory=list)

    def add(self, label: str, points: int, detail: str) -> None:
        self.findings.append(RiskFinding(label=label, points=points, detail=detail))
        self.score = min(100, self.score + points)

    def finalize(self) -> "RiskAssessment":
        for threshold, level in LEVEL_THRESHOLDS:
            if self.score >= threshold:
                self.level = level
                break
        return self


def assess_risk(
    address: str,
    graph: nx.MultiDiGraph,
    screener: SanctionsScreener,
    cluster_result: ClusterResult | None = None,
    coinjoin_matches: list[CoinJoinMatch] | None = None,
    peel_chains: list[PeelChainMatch] | None = None,
    large_cluster_threshold: int = 5,
) -> RiskAssessment:
    """Produce a :class:`RiskAssessment` for ``address`` given everything
    already computed about its surrounding graph."""
    assessment = RiskAssessment(address=address)

    # 1. Direct sanctions hit.
    direct_hit = screener.check(address)
    if direct_hit:
        assessment.add(
            "direct_sanctions_hit",
            SCORE_WEIGHTS["direct_sanctions_hit"],
            f"Address is directly listed on OFAC SDN ({_describe_hit(direct_hit)}).",
        )

    # 2. Indirect exposure: any sanctioned address reachable in the graph.
    if address in graph:
        try:
            hop_distances = nx.single_source_shortest_path_length(
                nx.Graph(graph), address
            )
        except Exception:  # pragma: no cover - defensive
            hop_distances = {}
        for node, hop in hop_distances.items():
            if node == address or hop == 0:
                continue
            hit = screener.check(node)
            if not hit:
                continue
            if hop == 1:
                key = "indirect_sanctions_hop1"
            elif hop == 2:
                key = "indirect_sanctions_hop2"
            else:
                key = "indirect_sanctions_hop3plus"
            assessment.add(
                key,
                SCORE_WEIGHTS[key],
                f"Sanctioned address {_short(node)} ({_describe_hit(hit)}) reachable "
                f"within {hop} hop(s).",
            )

    # 3. CoinJoin / mixer exposure.
    for match in coinjoin_matches or []:
        assessment.add(
            "coinjoin_exposure",
            SCORE_WEIGHTS["coinjoin_exposure"],
            f"Transaction {_short(match.txid)} has the shape of a CoinJoin/mixing "
            f"round ({match.num_inputs} inputs, {match.equal_output_count} equal "
            f"outputs of {match.equal_output_value_btc:.8f} BTC).",
        )

    # 4. Peel chains.
    for chain in peel_chains or []:
        points = SCORE_WEIGHTS["peel_chain_per_chain"] + min(
            30, chain.length * SCORE_WEIGHTS["peel_chain_length_bonus_per_hop"]
        )
        assessment.add(
            "peel_chain",
            points,
            f"Peel chain of length {chain.length} detected, peeling off "
            f"{sum(chain.peeled_amounts_btc):.8f} BTC across {chain.length} hops "
            f"while moving {chain.starting_value_btc:.8f} -> {chain.ending_value_btc:.8f} BTC.",
        )

    # 5. Large common-ownership cluster.
    if cluster_result:
        size = cluster_result.size_of(address)
        if size >= large_cluster_threshold:
            assessment.add(
                "large_cluster",
                SCORE_WEIGHTS["large_cluster"],
                f"Address co-spends with {size - 1} other address(es) in a single "
                "common-ownership cluster (large wallet or service).",
            )

    return assessment.finalize()


def _describe_hit(hit: SanctionsHit) -> str:
    name = hit.entity_name or f"entity #{hit.entity_id}"
    programs = ", ".join(hit.programs) if hit.programs else "unspecified program"
    return f"{name} / {programs}"


def _short(value: str, length: int = 10) -> str:
    return value if len(value) <= length else f"{value[:length]}…"
