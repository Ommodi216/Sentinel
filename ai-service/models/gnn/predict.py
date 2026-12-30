import torch
from pathlib import Path

from graph_builder import GraphBuilder
from graph_converter import GraphConverter
from gnn_model import GNNModel


MODEL_PATH = (
        Path(__file__).resolve().parent
        / "gnn_model.pt"
)


# =========================================================
# New Security Events
# =========================================================

events = [

    {
        "user": "admin",
        "source_ip": "192.168.1.20",
        "host": "server-01",
        "process": "sshd",
        "alert_id": 201,
        "alert_type": "BRUTE_FORCE"
    },

    {
        "user": "employee",
        "source_ip": "192.168.1.70",
        "host": "workstation-01",
        "process": "chrome",
        "alert_id": 202,
        "alert_type": "NORMAL_ACTIVITY"
    }

]


# =========================================================
# Build Graph
# =========================================================

graph = GraphBuilder.build(
    events
)


# =========================================================
# Convert Graph
# =========================================================

data = GraphConverter.convert(
    graph
)


# =========================================================
# Load Trained Model
# =========================================================

model = GNNModel(
    input_features=5,
    hidden_features=16,
    output_classes=2
)

model.load_state_dict(
    torch.load(
        MODEL_PATH,
        map_location="cpu"
    )
)

model.eval()


# =========================================================
# Prediction
# =========================================================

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


# =========================================================
# Display Results
# =========================================================

print()
print("======================================")
print(" SENTINEL GNN Prediction")
print("======================================")
print()

print(
    "Total Nodes:",
    data.num_nodes
)

print(
    "Total Edges:",
    data.num_edges
)

print()

print("===== NODE PREDICTIONS =====")

for index, node in enumerate(
        graph.nodes
):

    prediction = predictions[
        index
    ].item()

    attack_probability = probabilities[
        index
    ][1].item()

    if prediction == 1:

        status = "ATTACK-CHAIN"

    else:

        status = "NORMAL"

    print()

    print(
        "Node:",
        node.node_id
    )

    print(
        "Type:",
        node.node_type
    )

    print(
        "Value:",
        node.value
    )

    print(
        "Prediction:",
        status
    )

    print(
        "Attack Probability:",
        f"{attack_probability:.4f}"
    )


print()

print(
    "GNN prediction: SUCCESS"
)