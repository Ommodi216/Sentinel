from graph_builder import GraphBuilder
from label_builder import GraphLabelBuilder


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
    }

]


# -----------------------------------------
# Build graph
# -----------------------------------------

graph = GraphBuilder.build(
    events
)


# -----------------------------------------
# Build node labels
# -----------------------------------------

labels = GraphLabelBuilder.build_labels(
    graph,
    events
)


print()
print("======================================")
print(" SENTINEL GNN Label Builder Test")
print("======================================")
print()

print(
    "Total Nodes:",
    len(graph.nodes)
)

print(
    "Labels Shape:",
    labels.shape
)

print()

print("===== NODE LABELS =====")

for node, label in zip(
        graph.nodes,
        labels
):

    print(
        node.node_id,
        "|",
        node.node_type,
        "|",
        node.value,
        "| Label:",
        label.item()
    )

print()

print(
    "Attack-chain nodes:",
    int((labels == 1).sum())
)

print(
    "Normal nodes:",
    int((labels == 0).sum())
)

print()

print(
    "Label generation: SUCCESS"
)