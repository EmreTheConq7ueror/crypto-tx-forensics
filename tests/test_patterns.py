import networkx as nx

from crypto_forensics.patterns import detect_coinjoin_transactions, detect_peel_chains


def test_detects_coinjoin_shaped_transaction(make_transaction):
    inputs = [f"in{i}" for i in range(6)]
    outputs = [(f"out{i}", 100_000) for i in range(4)] + [("change", 50_000)]
    tx = make_transaction("mix1", inputs, outputs)

    matches = detect_coinjoin_transactions([tx])
    assert len(matches) == 1
    assert matches[0].equal_output_count == 4
    assert matches[0].equal_output_value_btc == 100_000 / 1e8


def test_ordinary_payment_is_not_flagged_as_coinjoin(make_transaction):
    tx = make_transaction("tx1", ["in0", "in1"], [("out0", 100_000), ("change", 5_000)])
    assert detect_coinjoin_transactions([tx]) == []


def _edge(graph, a, b, txid, value_btc):
    graph.add_edge(a, b, txid=txid, value_btc=value_btc, block_time=0)


def test_detects_a_simple_peel_chain():
    # addr0 --(peel small, continue big)--> addr1 --> addr2 --> addr3
    graph = nx.MultiDiGraph()
    _edge(graph, "addr0", "addr1", "tx0", 1.0)
    _edge(graph, "addr0", "merchant0", "tx0", 0.01)  # the peel
    _edge(graph, "addr1", "addr2", "tx1", 0.97)
    _edge(graph, "addr1", "merchant1", "tx1", 0.01)
    _edge(graph, "addr2", "addr3", "tx2", 0.94)
    _edge(graph, "addr2", "merchant2", "tx2", 0.01)

    chains = detect_peel_chains(graph, "addr0", min_chain_length=3)
    assert len(chains) == 1
    chain = chains[0]
    assert chain.length == 3
    assert chain.addresses[0] == "addr0"
    assert chain.addresses[-1] == "addr3"
    assert chain.ending_value_btc < chain.starting_value_btc


def test_no_peel_chain_for_simple_single_output_forwarding():
    graph = nx.MultiDiGraph()
    _edge(graph, "addr0", "addr1", "tx0", 1.0)
    _edge(graph, "addr1", "addr2", "tx1", 1.0)

    chains = detect_peel_chains(graph, "addr0", min_chain_length=2)
    assert chains == []


def test_short_chain_below_minimum_length_is_not_reported():
    graph = nx.MultiDiGraph()
    _edge(graph, "addr0", "addr1", "tx0", 1.0)
    _edge(graph, "addr0", "merchant0", "tx0", 0.01)

    chains = detect_peel_chains(graph, "addr0", min_chain_length=3)
    assert chains == []
