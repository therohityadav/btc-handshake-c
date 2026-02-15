/* * btc-handshake-c: A raw Bitcoin P2P handshake client.
 * Connects to a Bitcoin node, sends 'version', and parses the response.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <openssl/sha.h> // Requires libssl-dev

#define BITCOIN_PORT 8333
#define MAINNET_MAGIC 0xD9B4BEF9
#define BUF_SIZE 1024

// --- Structures ---
// Bitcoin Protocol Header (24 bytes)
struct __attribute__((packed)) msg_header {
    unsigned int magic;
    char command[12];
    unsigned int length;
    unsigned int checksum;
};

// NetAddr structure (used inside Version message)
struct __attribute__((packed)) net_addr {
    unsigned long long services;
    unsigned char ip[16];
    unsigned short port;
};

// Version Payload (86+ bytes)
struct __attribute__((packed)) version_payload {
    unsigned int version;
    unsigned long long services;
    long long timestamp;
    struct net_addr addr_recv;
    struct net_addr addr_from;
    unsigned long long nonce;
    unsigned char user_agent_len; // VarInt (assuming < 0xFD for simplicity)
    char user_agent[0];           // Variable length
    // Height and Relay follow, but we can omit for sending basic handshake
};

// --- Helpers ---
void sha256_double(const unsigned char *data, size_t len, unsigned char *out) {
    unsigned char hash1[SHA256_DIGEST_LENGTH];
    SHA256(data, len, hash1);
    SHA256(hash1, SHA256_DIGEST_LENGTH, out);
}

void print_hex(const char *label, const unsigned char *data, size_t len) {
    printf("%s: ", label);
    for(size_t i=0; i<len; i++) printf("%02x", data[i]);
    printf("\n");
}

int main() {
    printf("--- Bitcoin Raw C Handshake ---\n");

    // 1. Connection Setup (Connect to a known public DNS seed or node)
    // Using a reliable public node IP for demo (BitNodes). 
    // Ideally, resolve 'seed.bitcoin.sipa.be' via getaddrinfo.
    // For this script, we hardcode a known active node IP (replace if offline).
    const char *node_ip = "35.173.203.88"; // Example Node
    
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("Socket failed"); return 1; }

    struct sockaddr_in server;
    server.sin_family = AF_INET;
    server.sin_port = htons(BITCOIN_PORT);
    inet_pton(AF_INET, node_ip, &server.sin_addr);

    printf("[*] Connecting to %s:%d...\n", node_ip, BITCOIN_PORT);
    if (connect(sock, (struct sockaddr *)&server, sizeof(server)) < 0) {
        perror("Connection failed (Try a different IP)");
        return 1;
    }
    printf("[+] Connected!\n");

    // 2. Construct 'version' Payload
    // This is messy manual packing - exactly what systems engineers do.
    unsigned char payload[128];
    memset(payload, 0, sizeof(payload));
    
    // We need a pointer to traverse the buffer
    unsigned char *ptr = payload;
    
    // Version (70015)
    *(unsigned int *)ptr = 70015; ptr += 4;
    // Services (Node Network = 1)
    *(unsigned long long *)ptr = 1; ptr += 8;
    // Timestamp
    *(long long *)ptr = time(NULL); ptr += 8;
    
    // Addr Recv (Ignored by most nodes in handshake, empty is fine)
    *(unsigned long long *)ptr = 1; ptr += 8; // Services
    memset(ptr, 0, 10); ptr += 10;            // IPv4 mapping
    ptr[0] = 0xFF; ptr[1] = 0xFF; ptr += 2;
    inet_pton(AF_INET, node_ip, ptr); ptr += 4; // IP
    *(unsigned short *)ptr = htons(BITCOIN_PORT); ptr += 2; // Port

    // Addr From (Dummy)
    memset(ptr, 0, 26); ptr += 26; 

    // Nonce
    *(unsigned long long *)ptr = 0xDEADBEEF; ptr += 8;
    // User Agent (0 bytes)
    *(unsigned char *)ptr = 0; ptr += 1;
    // Start Height (0)
    *(unsigned int *)ptr = 0; ptr += 4;
    
    size_t payload_len = ptr - payload;

    // 3. Construct Header
    struct msg_header hdr;
    hdr.magic = MAINNET_MAGIC; // No endian swap needed if host is Little Endian
    strncpy(hdr.command, "version", 12);
    hdr.length = payload_len;
    
    // Checksum
    unsigned char hash[SHA256_DIGEST_LENGTH];
    sha256_double(payload, payload_len, hash);
    memcpy(&hdr.checksum, hash, 4);

    // 4. Send Message
    printf("[*] Sending 'version' message (%lu bytes)...\n", sizeof(hdr) + payload_len);
    send(sock, &hdr, sizeof(hdr), 0);
    send(sock, payload, payload_len, 0);

    // 5. Receive Response
    // We expect a 'version' message back, then 'verack'.
    unsigned char recv_buf[BUF_SIZE];
    ssize_t received = recv(sock, recv_buf, BUF_SIZE, 0);
    
    if (received > 0) {
        printf("[+] Received %ld bytes\n", received);
        struct msg_header *recv_hdr = (struct msg_header *)recv_buf;
        
        printf("    Command: %s\n", recv_hdr->command);
        printf("    Length:  %u\n", recv_hdr->length);
        
        // Sanity Check
        if (recv_hdr->magic == MAINNET_MAGIC) {
            printf("    Magic:   VALID (Mainnet)\n");
        }
        
        // If we got a 'version' message, the User Agent is inside.
        // It starts at: Header(24) + Ver(4) + Srv(8) + Time(8) + Addr(26) + Addr(26) + Nonce(8)
        // = Offset 104 (approx). 
        // Let's brute-force print the buffer to find the string.
        printf("    Dump: ");
        for (int i=0; i<received; i++) {
            if (recv_buf[i] >= 32 && recv_buf[i] <= 126) printf("%c", recv_buf[i]);
            else printf(".");
        }
        printf("\n");
    }

    close(sock);
    return 0;
}
