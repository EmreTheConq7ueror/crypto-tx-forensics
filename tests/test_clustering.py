from crypto_forensics.clustering import cluster_by_common_input


def test_two_addresses_spent_together_are_clustered(make_transaction):
    tx = make_transaction("tx1", ["addrA", "addrB"], [("addrC", 50_000)])
    result = cluster_by_common_input([tx])

    assert result.cluster_of("addrA") == {"addrA", "addrB"}
    assert result.cluster_of("addrB") == {"addrA", "addrB"}
    assert result.size_of("addrA") == 2


def test_clusters_transitively_merge_across_transactions(make_transaction):
    tx1 = make_transaction("tx1", ["addrA", "addrB"], [("addrX", 1000)])
    tx2 = make_transaction("tx2", ["addrB", "addrC"], [("addrY", 2000)])
    result = cluster_by_common_input([tx1, tx2])

    assert result.cluster_of("addrA") == {"addrA", "addrB", "addrC"}


def test_single_input_transaction_does_not_cluster(make_transaction):
    tx = make_transaction("tx1", ["addrA"], [("addrB", 1000)])
    result = cluster_by_common_input([tx])

    assert result.size_of("addrA") == 1
    assert result.clusters == {}


def test_coinjoin_shaped_transaction_is_excluded_by_default(make_transaction):
    # 6 inputs, 4 equal outputs -> looks like a CoinJoin round; the
    # common-input heuristic should NOT be applied here.
    inputs = [f"in{i}" for i in range(6)]
    outputs = [(f"out{i}", 100_000) for i in range(4)] + [("change", 50_000)]
    tx = make_transaction("tx1", inputs, outputs)

    result = cluster_by_common_input([tx], exclude_likely_coinjoin=True)
    assert result.clusters == {}


def test_coinjoin_exclusion_can_be_disabled(make_transaction):
    inputs = [f"in{i}" for i in range(6)]
    outputs = [(f"out{i}", 100_000) for i in range(4)] + [("change", 50_000)]
    tx = make_transaction("tx1", inputs, outputs)

    result = cluster_by_common_input([tx], exclude_likely_coinjoin=False)
    assert result.size_of("in0") == 6
