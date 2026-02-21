# c-packet-sniffer
# C Packet Sniffer (libpcap)

A simple packet sniffer written in C using libpcap on Linux.

## Features

- Captures Ethernet frames
- Extracts IPv4 header information
- Detects TCP and UDP protocols
- Displays:
  - MAC addresses
  - IP addresses
  - Source and destination ports

## Requirements

- Linux
- GCC
- libpcap-dev
- Root privileges

## Installation

```bash
sudo apt install libpcap-dev



## Compilation
gcc -Wall -Wextra src/sniffer.c -o sniffer -lpcap

## Run
sudo ./sniffer 
