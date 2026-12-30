import json
from pathlib import Path

import torch
import torch.nn.functional as F
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

from graph_builder import GraphBuilder
from graph_converter import GraphConverter
from label_builder import GraphLabelBuilder
from gnn_model import GNNModel


# =========================================================
# Configuration
# =========================================================

EPOCHS = 200
LEARNING_RATE = 0.01

MODEL_DIR = Path(__file__).resolve().parent

MODEL_PATH = MODEL_DIR / "gnn_model.pt"
METRICS_PATH = MODEL_DIR / "metrics.json"


# =========================================================
# Training Events
# =========================================================

events = [

    {
        "user": "admin",
        "source_ip": "192.168.1.20",
        "host": "server-01",
        "process": "sshd",
        "alert_id": 101,
        "alert_type": "BRUTE_FORCE",
        "attack": 1
    },

    {
        "user": "user01",
        "source_ip": "192.168.1.50",
        "host": "server-02",
        "process": "httpd",
        "alert_id": 102,
        "alert_type": "NORMAL_ACTIVITY",
        "attack": 0
    },

    {
        "user": "root",
        "source_ip": "10.0.0.15",
        "host": "db-server",
        "process": "sshd",
        "alert_id": 103,
        "alert_type": "UNAUTHORIZED_ACCESS",
        "attack": 1
    },

    {
        "user": "developer",
        "source_ip": "10.0.0.25",
        "host": "app-server",
        "process": "java",
        "alert_id": 104,
        "alert_type": "NORMAL_ACTIVITY",
        "attack": 0
    },

    {
        "user": "attacker",
        "source_ip": "172.16.0.50",
        "host": "web-server",
        "process": "nginx",
        "alert_id": 105,
        "alert_type": "BRUTE_FORCE",
        "attack": 1
    },

    {
        "user": "analyst",
        "source_ip": "172.16.0.60",
        "host": "workstation",
        "process": "chrome",
        "alert_id": 106,
        "alert_type": "NORMAL_ACTIVITY",
        "attack": 0
    }

]


# =========================================================
# Build Graph
# =========================================================

graph = GraphBuilder.build(
    events
)


# =========================================================
# Convert Graph → PyTorch Geometric
# =========================================================

data = GraphConverter.convert(
    graph
)


# =========================================================
# Generate Node Labels
# =========================================================

labels = GraphLabelBuilder.build_labels(
    graph,
    events
)

data.y = labels


# =========================================================
# Create Train / Test Masks
# =========================================================

num_nodes = data.num_nodes

train_mask = torch.zeros(
    num_nodes,
    dtype=torch.bool
)

test_mask = torch.zeros(
    num_nodes,
    dtype=torch.bool
)


# Use approximately 70% nodes for training

train_count = int(
    num_nodes * 0.7
)

train_mask[:train_count] = True
test_mask[train_count:] = True

data.train_mask = train_mask
data.test_mask = test_mask


# =========================================================
# Create GNN Model
# =========================================================

model = GNNModel(
    input_features=5,
    hidden_features=16,
    output_classes=2
)


optimizer = torch.optim.Adam(
    model.parameters(),
    lr=LEARNING_RATE
)


# =========================================================
# Training
# =========================================================

print()
print("======================================")
print(" SENTINEL GNN Training")
print("======================================")
print()

print(
    "Nodes:",
    data.num_nodes
)

print(
    "Edges:",
    data.num_edges
)

print(
    "Training Nodes:",
    int(train_mask.sum())
)

print(
    "Testing Nodes:",
    int(test_mask.sum())
)

print()


for epoch in range(
        1,
        EPOCHS + 1
):

    model.train()

    optimizer.zero_grad()

    output = model(
        data.x,
        data.edge_index
    )

    loss = F.cross_entropy(
        output[train_mask],
        data.y[train_mask]
    )

    loss.backward()

    optimizer.step()

    if (
            epoch == 1
            or epoch % 20 == 0
            or epoch == EPOCHS
    ):

        print(
            f"Epoch {epoch:03d} "
            f"| Loss: {loss.item():.6f}"
        )


# =========================================================
# Evaluation
# =========================================================

model.eval()

with torch.no_grad():

    output = model(
        data.x,
        data.edge_index
    )

    predictions = torch.argmax(
        output,
        dim=1
    )


y_true = (
    data.y[test_mask]
    .cpu()
    .numpy()
)

y_pred = (
    predictions[test_mask]
    .cpu()
    .numpy()
)


accuracy = accuracy_score(
    y_true,
    y_pred
)

precision = precision_score(
    y_true,
    y_pred,
    zero_division=0
)

recall = recall_score(
    y_true,
    y_pred,
    zero_division=0
)

f1 = f1_score(
    y_true,
    y_pred,
    zero_division=0
)


# =========================================================
# Save Model
# =========================================================

torch.save(
    model.state_dict(),
    MODEL_PATH
)


# =========================================================
# Save Metrics
# =========================================================

metrics = {

    "model": "GCN",

    "task": "Node-level attack-chain classification",

    "epochs": EPOCHS,

    "learning_rate": LEARNING_RATE,

    "nodes": data.num_nodes,

    "edges": data.num_edges,

    "accuracy": accuracy,

    "precision": precision,

    "recall": recall,

    "f1_score": f1

}


with open(
        METRICS_PATH,
        "w"
) as file:

    json.dump(
        metrics,
        file,
        indent=4
    )


# =========================================================
# Final Output
# =========================================================

print()

print("======================================")
print(" GNN Evaluation")
print("======================================")

print()

print(
    f"Accuracy : {accuracy:.4f}"
)

print(
    f"Precision: {precision:.4f}"
)

print(
    f"Recall   : {recall:.4f}"
)

print(
    f"F1 Score : {f1:.4f}"
)

print()

print(
    "Model saved:",
    MODEL_PATH
)

print(
    "Metrics saved:",
    METRICS_PATH
)

print()

print(
    "GNN training: SUCCESS"
)