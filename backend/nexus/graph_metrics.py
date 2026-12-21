"""Summarize supplied graph topology with bounded, cycle-safe paths."""

import networkx as nx


def graph_roots(graph, declared_roots=()):
    roots = sorted(set(declared_roots) & graph.nodes)
    if not roots:
        roots = sorted(node for node in graph if graph.in_degree(node) == 0 and graph.out_degree(node))
    return roots


def exposure_metrics(graph, declared_roots=(), *, max_roots=16):
    declared = set(declared_roots) & graph.nodes
    roots = graph_roots(graph, declared)
    provenance = "declared" if declared else "inferred"
    paths = {}
    for root in roots[:max_roots]:
        for node, path in nx.single_source_shortest_path(graph, root).items():
            paths.setdefault(node, []).append(path)
    root_set = set(roots)
    return {
        node: {
            "dependency_type": "direct" if node in root_set else "transitive" if node in paths else "unknown",
            "exposure_paths": paths.get(node, []),
            "transitive_depth": min((len(path) - 1 for path in paths.get(node, [])), default=None),
            "root_provenance": provenance if node in root_set else None,
        }
        for node in graph
    }
