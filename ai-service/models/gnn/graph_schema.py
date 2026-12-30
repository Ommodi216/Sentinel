from dataclasses import dataclass
from typing import List


@dataclass
class GraphNode:

    node_id: str
    node_type: str
    value: str


@dataclass
class GraphEdge:

    source: str
    target: str
    edge_type: str


@dataclass
class SecurityGraph:

    nodes: List[GraphNode]
    edges: List[GraphEdge]


ALLOWED_NODE_TYPES = {
    "USER",
    "IP",
    "HOST",
    "PROCESS",
    "ALERT"
}


ALLOWED_EDGE_TYPES = {
    "USER_TO_IP",
    "IP_TO_HOST",
    "HOST_TO_PROCESS",
    "IP_TO_ALERT",
    "USER_TO_ALERT",
    "PROCESS_TO_ALERT",
    "ALERT_TO_ALERT"
}


def validate_graph(
        graph: SecurityGraph
) -> bool:

    node_ids = set()

    for node in graph.nodes:

        if node.node_type not in ALLOWED_NODE_TYPES:

            raise ValueError(
                f"Invalid node type: {node.node_type}"
            )

        if node.node_id in node_ids:

            raise ValueError(
                f"Duplicate node ID: {node.node_id}"
            )

        node_ids.add(
            node.node_id
        )

    for edge in graph.edges:

        if edge.edge_type not in ALLOWED_EDGE_TYPES:

            raise ValueError(
                f"Invalid edge type: {edge.edge_type}"
            )

        if edge.source not in node_ids:

            raise ValueError(
                f"Unknown source node: {edge.source}"
            )

        if edge.target not in node_ids:

            raise ValueError(
                f"Unknown target node: {edge.target}"
            )

    return True