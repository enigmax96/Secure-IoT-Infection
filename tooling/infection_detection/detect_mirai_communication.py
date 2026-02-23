#!/usr/bin/env python3
"""
Searches all packets of a pcap for Mirai typical behaviour.
    - 0x00 byte on postion 0 and 1
TODO:
    - DDOS Detection
    - telnet/ ssh access attempts
    Usage:  python3 detect_mirai_communication.py <path/to/pcap>
"""
from scapy.all import rdpcap, IP, Ether
import sys

def find_00_bytes_in_pcap(pcap_file):
    """
    Prints the packet number and src/dst mac/ip adress of every packet, that has a 0x00 byte in position 0 and 1 of the raw payload.
    """
    packets = rdpcap(pcap_file)
    for packet_number, packet in enumerate(packets):
        if packet.haslayer('Raw') and packet.haslayer(Ether) and packet.haslayer(IP):
            payload = packet['Raw'].load
            
            # Check if the 0x00 byte is at position 0 and 1
            if payload[0:1] == b'\x00' and payload[1:2] == b'\x00':
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                src_mac = packet[Ether].src
                dst_mac = packet[Ether].dst

                print(f"Packet {packet_number + 1}:")
                print(f"  Source MAC: {src_mac}  Destination MAC: {dst_mac}")
                print(f"  Source IP: {src_ip}  Destination IP: {dst_ip}")
                print("-" * 50)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 detect_mirai_communication.py <path/to/pcap>")
    else:
        pcap_file = sys.argv[1]
        find_00_bytes_in_pcap(pcap_file)
