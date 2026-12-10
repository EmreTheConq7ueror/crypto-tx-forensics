import networkx as nx
import pytest

from crypto_forensics.risk import assess_risk
from crypto_forensics.sanctions import SanctionsScreener


@pytest.fixture
def screener():
    return SanctionsScreener(
        [
            {
                "entity_id": "1",
                "entity_name": "SANCTIONED ENTITY",
                "currency": "XBT",
                "address": "sanctioned_addr",
                "programs": ["CYBER2"],
                "lists": ["SDN List"],
            }
        ]
    )


def test_clean_address_scores_low(screener):
    graph = nx.MultiDiGraph()
    graph.add_node("clean_addr")
    assessment = assess_risk("clean_addr", graph, screener)
    assert assessment.score == 0
    assert assessment.level == "LOW"


def test_direct_sanctions_hit_is_critical(screener):
    graph = nx.MultiDiGraph()
    graph.add_node("sanctioned_addr")
    assessment = assess_risk("sanctioned_addr", graph, screener)
    assert assessment.score == 100
    assert assessment.level == "CRITICAL"
    assert any(f.label == "direct_sanctions_hit" for f in assessment.findings)


def test_one_hop_from_sanctioned_address_is_flagged(screener):
    graph = nx.MultiDiGraph()
    graph.add_edge("seed", "sanctioned_addr", txid="t1", value_btc=1.0, block_time=0)
    assessment = assess_risk("seed", graph, screener)
    assert assessment.score == 55
    assert assessment.level == "HIGH"


def test_two_hops_from_sanctioned_address_scores_less_than_one_hop(screener):
    graph = nx.MultiDiGraph()
    graph.add_edge("seed", "mid", txid="t1", value_btc=1.0, block_time=0)
    graph.add_edge("mid", "sanctioned_addr", txid="t2", value_btc=1.0, block_time=0)
    assessment = assess_risk("seed", graph, screener)
    assert assessment.score == 30
    assert assessment.score < 55


def test_score_never_exceeds_100(screener):
    graph = nx.MultiDiGraph()
    graph.add_node("sanctioned_addr")
    from crypto_forensics.patterns import CoinJoinMatch

    matches = [
        CoinJoinMatch("tx1", 6, 4, 0.1, 4),
        CoinJoinMatch("tx2", 6, 4, 0.1, 4),
    ]
    assessment = assess_risk(
        "sanctioned_addr", graph, screener, coinjoin_matches=matches
    )
    assert assessment.score == 100
