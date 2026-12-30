from graph_builder import GraphBuilder
from graph_converter import GraphConverter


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


# Build security graph

graph = GraphBuilder.build(
    events
)


# Convert graph to PyTorch Geometric

data = GraphConverter.convert(
    graph
)


print()
print("======================================")
print(" SENTINEL GNN Graph Converter Test")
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
    "Node Feature Shape:",
    data.x.shape
)

print(
    "Edge Index Shape:",
    data.edge_index.shape
)

print(
    "Edge Type Shape:",
    data.edge_type.shape
)

print()

print("===== NODE FEATURES =====")

print(data.x)

print()

print("===== EDGE INDEX =====")

print(data.edge_index)

print()

print("===== EDGE TYPES =====")

print(data.edge_type)

print()

print("Graph conversion: SUCCESS")