# IDS Cluster

Follow-up on my previous implementation of the **Raft consensus algorithm**.
The idea is to add a packet sniffer to each node. Every node listens on a different port, measures latency, and sends the information to the Raft leader.
Based on these metrics, the leader can decide how to adapt the cluster.
---

## Features

- **Distributed Consensus (Raft)**
  - Fault-tolerant coordination across nodes
  - Leader election and log replication for consistent decision-making

- **Packet Sniffing**
  - HTTPS traffic monitoring on port **443** (implemented)
  - SSH traffic monitoring on port **22** (part of it )
  - Extensible framework for adding more protocols/ports

- **Latency & Metrics Collection**
  - Nodes passively measure latency from sniffed traffic
  - Periodic reporting of metrics to the Raft leader

- **Backup**
  - Raft is also doing fregvent backup and is able to start from it

- **Scalable Node Architecture**
  - Each node runs independently with a dedicated sniffer

---

## Technical Stack

- **C++21** – Core implementation using modern language features
- **Raft Algorithm** – Provides consensus and high availability
- **libpcap**  Packet capture engine for traffic analysis
