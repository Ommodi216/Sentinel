import torch
from torch_geometric.data import Data

from graph_schema import SecurityGraph


class GraphConverter:
    """
    Converts SENTINEL SecurityGraph into a
    PyTorch Geometric Data object.
    """

    NODE_TYPE_MAPPING = {
        "USER": 0,
        "IP": 1,
        "HOST": 2,
        "PROCESS": 3,
        "ALERT": 4
    }

    EDGE_TYPE_MAPPING = {
        "USER_TO_IP": 0,
        "IP_TO_HOST": 1,
        "HOST_TO_PROCESS": 2,
        "IP_TO_ALERT": 3,
        "USER_TO_ALERT": 4,
        "PROCESS_TO_ALERT": 5,
        "ALERT_TO_ALERT": 6
    }

    @staticmethod
    def convert(
            graph: SecurityGraph
    ) -> Data:

        # ---------------------------------
        # Node ID → numerical index
        # ---------------------------------

        node_index = {}

        for index, node in enumerate(graph.nodes):

            node_index[node.node_id] = index

        # ---------------------------------
        # Node Features
        # ---------------------------------

        node_features = []

        for node in graph.nodes:

            feature = [0.0] * 5

            node_type_index = (
                GraphConverter.NODE_TYPE_MAPPING[
                    node.node_type
                ]
            )

            feature[node_type_index] = 1.0

            node_features.append(feature)

        x = torch.tensor(
            node_features,
            dtype=torch.float
        )

        # ---------------------------------
        # Edges
        # ---------------------------------

        edge_index = []
        edge_types = []

        for edge in graph.edges:

            source_index = node_index[
                edge.source
            ]

            target_index = node_index[
                edge.target
            ]

            edge_index.append(
                [
                    source_index,
                    target_index
                ]
            )

            edge_types.append(
                GraphConverter.EDGE_TYPE_MAPPING[
                    edge.edge_type
                ]
            )

        # ---------------------------------
        # PyTorch Geometric format
        # ---------------------------------

        if edge_index:

            edge_index = torch.tensor(
                edge_index,
                dtype=torch.long
            ).t().contiguous()

        else:

            edge_index = torch.empty(
                (2, 0),
                dtype=torch.long
            )

        edge_type = torch.tensor(
            edge_types,
            dtype=torch.long
        )

        # ---------------------------------
        # Create Data object
        # ---------------------------------

        data = Data(
            x=x,
            edge_index=edge_index,
            edge_type=edge_type
        )

        return data