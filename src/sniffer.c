#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <arpa/inet.h>  // for ntohs(), ntohl()
#include <netinet/in.h> // for IPPROTO_TCP, IPPROTO_UDP

// Ethernet header
struct ethernet_header {
    unsigned char dest_mac[6];
    unsigned char src_mac[6];
    unsigned short type; // EtherType
};

// IPv4 header (minimum)
struct ip_header {
    unsigned char version_ihl;
    unsigned char tos;
    unsigned short total_length;
    unsigned short identification;
    unsigned short flags_fragment;
    unsigned char ttl;
    unsigned char protocol;
    unsigned short checksum;
    unsigned int src_ip;
    unsigned int dest_ip;
};

// TCP header (minimum)
struct tcp_header {
    unsigned short src_port;
    unsigned short dest_port;
    unsigned int sequence;
    unsigned int acknowledgment;
    unsigned short offset_reserved_flags;
    unsigned short window;
    unsigned short checksum;
    unsigned short urgent_pointer;
};

// UDP header (fixed 8 bytes)
struct udp_header {
    unsigned short src_port;
    unsigned short dest_port;
    unsigned short length;
    unsigned short checksum;
};

// Function to print MAC in readable format
void print_mac(unsigned char *mac) {
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

// Callback for pcap_loop
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    if(header->caplen < 14) return; // safety check

    struct ethernet_header *eth = (struct ethernet_header *) packet;
    unsigned short eth_type = ntohs(eth->type);

    printf("\n=== Packet Captured ===\n");
    printf("Source MAC: "); print_mac(eth->src_mac); printf("\n");
    printf("Dest MAC  : "); print_mac(eth->dest_mac); printf("\n");
    printf("EtherType : 0x%04X\n", eth_type);

    if(eth_type != 0x0800) return; // ignore non-IPv4

    if(header->caplen < 14 + 20) return; // minimal IPv4 header

    struct ip_header *ip = (struct ip_header *) (packet + 14);
    unsigned int ip_header_len = (ip->version_ihl & 0x0F) * 4;

    char src_ip[16], dest_ip[16];
    inet_ntop(AF_INET, &(ip->src_ip), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &(ip->dest_ip), dest_ip, sizeof(dest_ip));

    printf("Source IP : %s\n", src_ip);
    printf("Dest IP   : %s\n", dest_ip);
    printf("Protocol  : %u\n", ip->protocol);

    unsigned char *transport = (u_char *)(packet + 14 + ip_header_len);

    if(ip->protocol == IPPROTO_TCP) {
        if(header->caplen < 14 + ip_header_len + 20) return; // minimal TCP
        struct tcp_header *tcp = (struct tcp_header *) transport;
        printf("Source Port : %u\n", ntohs(tcp->src_port));
        printf("Dest Port   : %u\n", ntohs(tcp->dest_port));
    } else if(ip->protocol == IPPROTO_UDP) {
        if(header->caplen < 14 + ip_header_len + 8) return; // UDP header
        struct udp_header *udp = (struct udp_header *) transport;
        printf("Source Port : %u\n", ntohs(udp->src_port));
        printf("Dest Port   : %u\n", ntohs(udp->dest_port));
    }
}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    // Open default device
    char *dev = pcap_lookupdev(errbuf);
    if(dev == NULL) {
        printf("Error finding device: %s\n", errbuf);
        return 1;
    }
    printf("Using device: %s\n", dev);

    handle = pcap_open_live(dev, 65535, 1, 1000, errbuf);
    if(handle == NULL) {
        printf("Could not open device: %s\n", errbuf);
        return 1;
    }

    // Capture packets indefinitely
    pcap_loop(handle, 0, packet_handler, NULL);

    pcap_close(handle);
    return 0;
}
