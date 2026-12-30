from typing import Any, Dict, List

from graph_schema import (
    GraphNode,
    GraphEdge,
    SecurityGraph,
    validate_graph
)

class GraphBuilder:
    """
    Builds a security relationship graph from
    normalized SENTINEL security events.
    """

    @staticmethod
    def build(
            events: List[Dict[str, Any]]
    ) -> SecurityGraph:

        nodes = []
        edges = []

        node_ids = set()

        def add_node(
                node_id: str,
                node_type: str,
                value: str
        ):

            if node_id not in node_ids:

                nodes.append(
                    GraphNode(
                        node_id=node_id,
                        node_type=node_type,
                        value=str(value)
                    )
                )

                node_ids.add(
                    node_id
                )

        def add_edge(
                source: str,
                target: str,
                edge_type: str
        ):

            edges.append(
                GraphEdge(
                    source=source,
                    target=target,
                    edge_type=edge_type
                )
            )

        for event in events:

            user = event.get(
                "user"
            )

            source_ip = event.get(
                "source_ip"
            )

            host = event.get(
                "host"
            )

            process = event.get(
                "process"
            )

            alert_id = event.get(
                "alert_id"
            )

            alert_type = event.get(
                "alert_type"
            )

            if user:

                user_id = (
                    f"user:{user}"
                )

                add_node(
                    user_id,
                    "USER",
                    user
                )

            if source_ip:

                ip_id = (
                    f"ip:{source_ip}"
                )

                add_node(
                    ip_id,
                    "IP",
                    source_ip
                )

            if host:

                host_id = (
                    f"host:{host}"
                )

                add_node(
                    host_id,
                    "HOST",
                    host
                )

            if process:

                process_id = (
                    f"process:{process}"
                )

                add_node(
                    process_id,
                    "PROCESS",
                    process
                )

            if alert_id:

                alert_id_value = (
                    f"alert:{alert_id}"
                )

                alert_value = (
                    alert_type
                    if alert_type
                    else "SECURITY_ALERT"
                )

                add_node(
                    alert_id_value,
                    "ALERT",
                    alert_value
                )

            # USER → IP

            if user and source_ip:

                add_edge(
                    f"user:{user}",
                    f"ip:{source_ip}",
                    "USER_TO_IP"
                )

            # IP → HOST

            if source_ip and host:

                add_edge(
                    f"ip:{source_ip}",
                    f"host:{host}",
                    "IP_TO_HOST"
                )

            # HOST → PROCESS

            if host and process:

                add_edge(
                    f"host:{host}",
                    f"process:{process}",
                    "HOST_TO_PROCESS"
                )

            # IP → ALERT

            if source_ip and alert_id:

                add_edge(
                    f"ip:{source_ip}",
                    f"alert:{alert_id}",
                    "IP_TO_ALERT"
                )

            # USER → ALERT

            if user and alert_id:

                add_edge(
                    f"user:{user}",
                    f"alert:{alert_id}",
                    "USER_TO_ALERT"
                )

            # PROCESS → ALERT

            if process and alert_id:

                add_edge(
                    f"process:{process}",
                    f"alert:{alert_id}",
                    "PROCESS_TO_ALERT"
                )

        graph = SecurityGraph(
            nodes=nodes,
            edges=edges
        )

        validate_graph(
            graph
        )

        return graph