# Bitcoin P2P Handshake (C Implementation)

A minimalist, dependency-free C client that connects to the Bitcoin Mainnet, performs the initial P2P handshake, and decodes the node's `version` response.

## ⚡ Why this exists
To understand the Bitcoin wire protocol (BIP-155, BIP-324) at the byte level, I built a raw TCP client that:
1.  Manually constructs `msg_header` and `version` payloads.
2.  Calculates double-SHA256 checksums for message integrity.
3.  Parses the raw byte stream from live Bitcoin nodes.

## 🚀 Usage
```bash
make
./btc-handshake