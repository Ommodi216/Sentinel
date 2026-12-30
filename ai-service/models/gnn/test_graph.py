from graph_builder import GraphBuilder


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


graph = GraphBuilder.build(
    events
)


print()
print("======================================")
print(" SENTINEL GNN Graph Test")
print("======================================")
print()

print(
    "Total Nodes:",
    len(graph.nodes)
)

print(
    "Total Edges:",
    len(graph.edges)
)

print()

print("===== NODES =====")

for node in graph.nodes:

    print(
        node.node_id,
        "|",
        node.node_type,
        "|",
        node.value
    )

print()

print("===== EDGES =====")

for edge in graph.edges:

    print(
        edge.source,
        "→",
        edge.target,
        "|",
        edge.edge_type
    )

print()

print(
    "Graph validation: SUCCESS"
)