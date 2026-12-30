from typing import List, Dict, Any

import torch

from graph_schema import SecurityGraph


class GraphLabelBuilder:
    """
    Creates node-level labels for GNN training.

    Label:
        0 = normal
        1 = attack-chain / security-related
    """

    @staticmethod
    def build_labels(
            graph: SecurityGraph,
            events: List[Dict[str, Any]]
    ) -> torch.Tensor:

        # -----------------------------------------
        # Identify attack alert IDs
        # -----------------------------------------

        attack_alert_ids = set()

        for event in events:

            attack = event.get(
                "attack",
                0
            )

            alert_id = event.get(
                "alert_id"
            )

            if (
                    attack == 1
                    and alert_id is not None
            ):

                attack_alert_ids.add(
                    f"alert:{alert_id}"
                )

        # -----------------------------------------
        # Start all nodes as NORMAL
        # -----------------------------------------

        labels = [
            0
            for _ in graph.nodes
        ]

        node_index = {
            node.node_id: index
            for index, node in enumerate(graph.nodes)
        }

        # -----------------------------------------
        # Mark attack alerts
        # -----------------------------------------

        for alert_node in attack_alert_ids:

            if alert_node in node_index:

                labels[
                    node_index[alert_node]
                ] = 1

        # -----------------------------------------
        # Propagate attack label through
        # graph relationships
        # -----------------------------------------

        attack_nodes = set(
            attack_alert_ids
        )

        changed = True

        while changed:

            changed = False

            for edge in graph.edges:

                if edge.target in attack_nodes:

                    if edge.source not in attack_nodes:

                        attack_nodes.add(
                            edge.source
                        )

                        changed = True

        # -----------------------------------------
        # Apply final labels
        # -----------------------------------------

        for node_id in attack_nodes:

            if node_id in node_index:

                labels[
                    node_index[node_id]
                ] = 1

        return torch.tensor(
            labels,
            dtype=torch.long
        )