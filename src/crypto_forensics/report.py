"""
Self-contained HTML investigation report.

Renders the traced flow graph as an interactive node/edge diagram (via the
vis-network library, loaded from a CDN) alongside the risk assessment,
sanctions hits, and detected obfuscation patterns. The output is a single
``.html`` file with no server and no build step -- open it in any
browser.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

import networkx as nx

from .clustering import ClusterResult
from .patterns import CoinJoinMatch, PeelChainMatch
from .risk import RiskAssessment
from .sanctions import SanctionsScreener

LEVEL_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#ca8a04",
    "LOW": "#16a34a",
}

NODE_COLOR_DEFAULT = "#3b82f6"
NODE_COLOR_SEED = "#f59e0b"
NODE_COLOR_SANCTIONED = "#dc2626"
NODE_COLOR_CLUSTER = "#8b5cf6"


def _short_addr(addr: str) -> str:
    if len(addr) <= 14:
        return addr
    return f"{addr[:8]}…{addr[-6:]}"


def _build_graph_payload(
    graph: nx.MultiDiGraph,
    seed_address: str,
    screener: SanctionsScreener,
    cluster_result: ClusterResult | None,
) -> dict:
    nodes = []
    for node_id, data in graph.nodes(data=True):
        hit = screener.check(node_id)
        is_clustered = bool(cluster_result and cluster_result.size_of(node_id) > 1)

        if node_id == seed_address:
            color = NODE_COLOR_SEED
        elif hit:
            color = NODE_COLOR_SANCTIONED
        elif is_clustered:
            color = NODE_COLOR_CLUSTER
        else:
            color = NODE_COLOR_DEFAULT

        tooltip_lines = [html.escape(node_id)]
        if node_id == seed_address:
            tooltip_lines.append("[Seed address]")
        if hit:
            name = hit.entity_name or f"entity #{hit.entity_id}"
            tooltip_lines.append(f"OFAC SDN MATCH: {html.escape(name)}")
            if hit.programs:
                tooltip_lines.append("Program(s): " + html.escape(", ".join(hit.programs)))
        if is_clustered and cluster_result:
            tooltip_lines.append(
                f"Clustered with {cluster_result.size_of(node_id) - 1} other address(es)"
            )

        nodes.append(
            {
                "id": node_id,
                "label": _short_addr(node_id),
                "title": "\n".join(tooltip_lines),
                "color": color,
                "shape": "star" if node_id == seed_address else "dot",
                "size": 22 if node_id == seed_address else (16 if hit else 12),
            }
        )

    edges = []
    for u, v, data in graph.edges(data=True):
        value = data.get("value_btc", 0)
        edges.append(
            {
                "from": u,
                "to": v,
                "label": f"{value:.6f} BTC",
                "title": f"txid: {html.escape(data.get('txid', '?'))}",
                "arrows": "to",
                "color": {"color": "#94a3b8"},
            }
        )

    return {"nodes": nodes, "edges": edges}


def generate_report_html(
    seed_address: str,
    graph: nx.MultiDiGraph,
    assessment: RiskAssessment,
    screener: SanctionsScreener,
    cluster_result: ClusterResult | None = None,
    coinjoin_matches: list[CoinJoinMatch] | None = None,
    peel_chains: list[PeelChainMatch] | None = None,
    trace_depth: int = 2,
    trace_direction: str = "forward",
) -> str:
    """Render a full standalone HTML investigation report as a string."""
    payload = _build_graph_payload(graph, seed_address, screener, cluster_result)
    level_color = LEVEL_COLORS.get(assessment.level, "#64748b")
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    findings_rows = "".join(
        f"<tr><td><code>{html.escape(f.label)}</code></td>"
        f"<td class='pts'>+{f.points}</td>"
        f"<td>{html.escape(f.detail)}</td></tr>"
        for f in assessment.findings
    ) or "<tr><td colspan='3' class='muted'>No risk signals detected.</td></tr>"

    coinjoin_rows = "".join(
        f"<tr><td><code>{html.escape(m.txid)}</code></td>"
        f"<td>{m.num_inputs}</td><td>{m.num_outputs}</td>"
        f"<td>{m.equal_output_count} × {m.equal_output_value_btc:.8f} BTC</td></tr>"
        for m in (coinjoin_matches or [])
    ) or "<tr><td colspan='4' class='muted'>None detected.</td></tr>"

    peel_rows = "".join(
        f"<tr><td>{c.length}</td>"
        f"<td>{c.starting_value_btc:.8f} BTC</td>"
        f"<td>{c.ending_value_btc:.8f} BTC</td>"
        f"<td>{sum(c.peeled_amounts_btc):.8f} BTC</td></tr>"
        for c in (peel_chains or [])
    ) or "<tr><td colspan='4' class='muted'>None detected.</td></tr>"

    return _TEMPLATE.format(
        seed_address=html.escape(seed_address),
        generated_at=generated_at,
        trace_depth=trace_depth,
        trace_direction=trace_direction,
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
        score=assessment.score,
        level=assessment.level,
        level_color=level_color,
        findings_rows=findings_rows,
        coinjoin_rows=coinjoin_rows,
        peel_rows=peel_rows,
        graph_json=json.dumps(payload),
    )


_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Crypto Forensics Report — {seed_address}</title>
<script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: -apple-system, Segoe UI, Roboto, sans-serif;
    background: #0f172a; color: #e2e8f0;
  }}
  header {{
    padding: 24px 32px; border-bottom: 1px solid #1e293b;
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 16px;
  }}
  header h1 {{ margin: 0 0 4px; font-size: 20px; font-weight: 600; }}
  header .addr {{ font-family: ui-monospace, Consolas, monospace; color: #94a3b8; font-size: 13px; word-break: break-all; }}
  .badge {{
    display: inline-flex; align-items: center; gap: 10px;
    padding: 10px 18px; border-radius: 10px; font-weight: 700; font-size: 15px;
    background: {level_color}22; border: 1px solid {level_color}; color: {level_color};
  }}
  .badge .score {{ font-size: 24px; }}
  main {{ padding: 24px 32px; display: grid; grid-template-columns: 1fr; gap: 24px; }}
  #network {{ width: 100%; height: 560px; background: #111827; border: 1px solid #1e293b; border-radius: 12px; }}
  .legend {{ display: flex; gap: 18px; flex-wrap: wrap; font-size: 12px; color: #94a3b8; margin-top: 10px; }}
  .legend span {{ display: inline-flex; align-items: center; gap: 6px; }}
  .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}
  section {{ background: #111827; border: 1px solid #1e293b; border-radius: 12px; padding: 20px 24px; }}
  section h2 {{ margin: 0 0 14px; font-size: 15px; color: #cbd5e1; text-transform: uppercase; letter-spacing: 0.04em; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e293b; vertical-align: top; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  td.pts {{ color: #f87171; font-weight: 700; white-space: nowrap; }}
  code {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #93c5fd; }}
  .muted {{ color: #64748b; }}
  .meta {{ display: flex; gap: 28px; flex-wrap: wrap; font-size: 13px; color: #94a3b8; }}
  footer {{ padding: 20px 32px; color: #475569; font-size: 12px; border-top: 1px solid #1e293b; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>Crypto Transaction Forensics Report</h1>
    <div class="addr">{seed_address}</div>
  </div>
  <div class="badge"><span class="score">{score}</span>/100 — {level}</div>
</header>
<main>
  <section>
    <h2>Trace Summary</h2>
    <div class="meta">
      <div>Generated: {generated_at}</div>
      <div>Direction: {trace_direction}</div>
      <div>Depth: {trace_depth} hop(s)</div>
      <div>Addresses mapped: {node_count}</div>
      <div>Transactions mapped: {edge_count}</div>
    </div>
  </section>
  <section>
    <h2>Fund Flow Graph</h2>
    <div id="network"></div>
    <div class="legend">
      <span><i class="dot" style="background:#f59e0b"></i> seed address</span>
      <span><i class="dot" style="background:#dc2626"></i> OFAC SDN match</span>
      <span><i class="dot" style="background:#8b5cf6"></i> common-ownership cluster</span>
      <span><i class="dot" style="background:#3b82f6"></i> traced address</span>
    </div>
  </section>
  <section>
    <h2>Risk Findings</h2>
    <table>
      <thead><tr><th>Signal</th><th>Points</th><th>Detail</th></tr></thead>
      <tbody>{findings_rows}</tbody>
    </table>
  </section>
  <section>
    <h2>CoinJoin / Mixer Pattern Matches</h2>
    <table>
      <thead><tr><th>txid</th><th>inputs</th><th>outputs</th><th>equal-output shape</th></tr></thead>
      <tbody>{coinjoin_rows}</tbody>
    </table>
  </section>
  <section>
    <h2>Peel Chain Matches</h2>
    <table>
      <thead><tr><th>hops</th><th>starting value</th><th>ending value</th><th>total peeled</th></tr></thead>
      <tbody>{peel_rows}</tbody>
    </table>
  </section>
</main>
<footer>
  Generated by crypto-forensics (open source). Heuristic risk research tool — not a legal
  sanctions determination. Sanctions data: U.S. Treasury OFAC SDN list. Blockchain data:
  public Esplora API. For compliance research and educational use only.
</footer>
<script>
  const payload = {graph_json};
  const nodes = new vis.DataSet(payload.nodes);
  const edges = new vis.DataSet(payload.edges);
  const container = document.getElementById('network');
  const data = {{ nodes, edges }};
  const options = {{
    layout: {{ improvedLayout: true }},
    physics: {{ solver: 'forceAtlas2Based', forceAtlas2Based: {{ gravitationalConstant: -60, springLength: 140 }}, stabilization: {{ iterations: 150 }} }},
    nodes: {{ font: {{ color: '#e2e8f0', size: 12 }}, borderWidth: 2 }},
    edges: {{ font: {{ color: '#94a3b8', size: 10, strokeWidth: 0 }}, smooth: {{ type: 'dynamic' }} }},
    interaction: {{ hover: true, tooltipDelay: 80 }},
  }};
  new vis.Network(container, data, options);
</script>
</body>
</html>
"""
