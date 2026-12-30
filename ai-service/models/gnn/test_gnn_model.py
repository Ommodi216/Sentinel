import torch

from graph_builder import GraphBuilder
from graph_converter import GraphConverter
from gnn_model import GNNModel


events = [

    {
        "user": "admin",
        "source_ip": "192.168.1.20",
        "host": "server-01",
        "process": "sshd",
        "alert_id": 101,
        "alert_type": "BRUTE_FORCE"
    },

    {
        "user": "admin",
        "source_ip": "192.168.1.20",
        "host": "server-01",
        "process": "sshd",
        "alert_id": 102,
        "alert_type": "UNAUTHORIZED_ACCESS"
    }

]


# -----------------------------------------
# Build Security Graph
# -----------------------------------------

graph = GraphBuilder.build(
    events
)


# -----------------------------------------
# Convert to PyTorch Geometric
# -----------------------------------------

data = GraphConverter.convert(
    graph
)


# -----------------------------------------
# Create GNN Model
# -----------------------------------------

model = GNNModel(
    input_features=5,
    hidden_features=16,
    output_classes=2
)


# -----------------------------------------
# Forward Pass
# -----------------------------------------

output = model(
    data.x,
    data.edge_index
)


# -----------------------------------------
# Display Results
# -----------------------------------------

print()
print("======================================")
print(" SENTINEL GNN Model Test")
print("======================================")
print()

print(
    "Number of Nodes:",
    data.num_nodes
)

print(
    "Number of Edges:",
    data.num_edges
)

print(
    "Input Shape:",
    data.x.shape
)

print(
    "Output Shape:",
    output.shape
)

print()

print("===== GNN OUTPUT =====")

print(output)

print()

predictions = torch.argmax(
    output,
    dim=1
)

print("===== NODE PREDICTIONS =====")

print(predictions)

print()

print(
    "GNN forward pass: SUCCESS"
)