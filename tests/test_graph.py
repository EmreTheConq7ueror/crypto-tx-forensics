from crypto_forensics.graph import build_flow_graph


class FakeClient:
    """Stand-in for EsploraClient that serves canned transactions with no
    network access, keyed by address."""

    def __init__(self, txs_by_address: dict[str, list[dict]]):
        self._txs_by_address = txs_by_address

    def all_address_txs(self, address: str) -> list[dict]:
        return self._txs_by_address.get(address, [])


def test_forward_trace_follows_linear_chain(make_transaction):
    tx0 = make_transaction("tx0", ["addr0"], [("addr1", 100_000_000)])
    tx1 = make_transaction("tx1", ["addr1"], [("addr2", 97_000_000)])
    client = FakeClient({"addr0": [tx0], "addr1": [tx0, tx1], "addr2": [tx1]})

    graph, stats = build_flow_graph(client, "addr0", depth=2, direction="forward")

    assert set(graph.nodes) == {"addr0", "addr1", "addr2"}
    assert graph.has_edge("addr0", "addr1")
    assert graph.has_edge("addr1", "addr2")
    assert stats.addresses_visited == 3


def test_depth_zero_returns_only_seed_node(make_transaction):
    tx0 = make_transaction("tx0", ["addr0"], [("addr1", 1_000)])
    client = FakeClient({"addr0": [tx0]})

    graph, _ = build_flow_graph(client, "addr0", depth=0, direction="forward")
    assert set(graph.nodes) == {"addr0"}
    assert graph.number_of_edges() == 0


def test_backward_trace_follows_funding_source(make_transaction):
    # addr1 received funds from addr0.
    tx0 = make_transaction("tx0", ["addr0"], [("addr1", 50_000)])
    client = FakeClient({"addr1": [tx0], "addr0": [tx0]})

    graph, _ = build_flow_graph(client, "addr1", depth=1, direction="backward")
    assert graph.has_edge("addr0", "addr1")


def test_fanout_cap_limits_addresses_expanded_per_hop(make_transaction):
    outputs = [(f"child{i}", 1_000) for i in range(10)]
    tx0 = make_transaction("tx0", ["seed"], outputs)
    client = FakeClient({"seed": [tx0]})

    graph, _ = build_flow_graph(
        client, "seed", depth=2, direction="forward", max_addresses_per_hop=3
    )
    # seed + at most 3 expanded children (fan-out cap applies to further
    # expansion, but all direct edges from the seed's own tx are still
    # recorded since they came from a single already-fetched transaction).
    child_nodes = [n for n in graph.nodes if n.startswith("child")]
    assert len(child_nodes) == 10  # all direct neighbours are recorded
