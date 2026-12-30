import sys
from pathlib import Path
from typing import Any, Dict, List

import torch


# =========================================================
# Add GNN model directory to Python path
# =========================================================

GNn_DIRECTORY = (
        Path(__file__).resolve().parent
        / ".."
        / "models"
        / "gnn"
)

GNN_DIRECTORY = GNn_DIRECTORY.resolve()

if str(GNN_DIRECTORY) not in sys.path:
    sys.path.insert(
        0,
        str(GNN_DIRECTORY)
    )


from graph_builder import GraphBuilder
from graph_converter import GraphConverter
from gnn_model import GNNModel


class GNNService:

    _model = None

    MODEL_PATH = (
            GNN_DIRECTORY
            / "gnn_model.pt"
    )

    @classmethod
    def load_model(cls):

        if cls._model is not None:
            return cls._model

        model = GNNModel(
            input_features=5,
            hidden_features=16,
            output_classes=2
        )

        model.load_state_dict(
            torch.load(
                cls.MODEL_PATH,
                map_location="cpu"
            )
        )

        model.eval()

        cls._model = model

        return cls._model

    @classmethod
    def predict(
            cls,
            events: List[Dict[str, Any]]
    ) -> Dict[str, Any]:

        if not events:

            return {
                "model": "GNN",
                "attack_chain_detected": False,
                "node_count": 0,
                "edge_count": 0,
                "attack_nodes": [],
                "nodes": []
            }

        # ---------------------------------------------
        # Build security graph
        # ---------------------------------------------

        graph = GraphBuilder.build(
            events
        )

        # ---------------------------------------------
        # Convert graph to PyTorch Geometric
        # ---------------------------------------------

        data = GraphConverter.convert(
            graph
        )

        # ---------------------------------------------
        # Load model
        # ---------------------------------------------

        model = cls.load_model()

        # ---------------------------------------------
        # Prediction
        # ---------------------------------------------

        with torch.no_grad():

            output = model(
                data.x,
                data.edge_index
            )

            probabilities = torch.softmax(
                output,
                dim=1
            )

            predictions = torch.argmax(
                output,
                dim=1
            )

        # ---------------------------------------------
        # Build node results
        # ---------------------------------------------

        node_results = []

        attack_nodes = []

        for index, node in enumerate(
                graph.nodes
        ):

            prediction = predictions[
                index
            ].item()

            attack_probability = probabilities[
                index
            ][1].item()

            is_attack_chain = (
                    prediction == 1
            )

            if is_attack_chain:

                attack_nodes.append(
                    node.node_id
                )

            node_results.append(
                {
                    "node_id": node.node_id,
                    "node_type": node.node_type,
                    "value": node.value,
                    "prediction": prediction,
                    "label": (
                        "ATTACK-CHAIN"
                        if is_attack_chain
                        else "NORMAL"
                    ),
                    "attack_probability": round(
                        float(attack_probability),
                        6
                    )
                }
            )

        # ---------------------------------------------
        # Attack-chain detection
        # ---------------------------------------------

        attack_chain_detected = (
                len(attack_nodes) > 0
        )

        # ---------------------------------------------
        # Return GNN result
        # ---------------------------------------------

        return {
            "model": "GNN",
            "attack_chain_detected": (
                attack_chain_detected
            ),
            "node_count": int(
                data.num_nodes
            ),
            "edge_count": int(
                data.num_edges
            ),
            "attack_nodes": attack_nodes,
            "nodes": node_results
        }