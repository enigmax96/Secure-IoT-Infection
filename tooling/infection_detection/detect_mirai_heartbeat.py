#!/usr/bin/env python3
"""
Runs over a directory of pcaps. Counts the heartbeats (x00 x00) since the last FIN flag or the start of the script. Also looks for Reset flags.
Usage: python3 detect_mirai_heartbeat.py <path/to/pcap_directory> <IP-Address of infected device> <IP-Adress of the C2 Server>
"""

import os
import sys
from scapy.all import rdpcap, Ether, IP, TCP, Raw

def get_all_packets(pcap_file, infected_ip_address, c2_server_ip):
    """
    Stores all packet of a given ip combination (infected device and c2 server) in a dictionary with an incremental key 
    and {src_ip, dst_ip, src_mac, dst_mac, payload, flags} as value.
    """
    packets = rdpcap(pcap_file)
    packet_index = 0
    all_packets_for_infected_ip = {}
    for i, packet in enumerate(packets):
        if packet.haslayer(Ether) and packet.haslayer(IP) and packet.haslayer(TCP):
            if (packet[IP].src == infected_ip_address and packet[IP].dst == c2_server_ip) or (packet[IP].src == c2_server_ip and packet[IP].dst == infected_ip_address) :
                if packet.haslayer(Raw): 
                    all_packets_for_infected_ip[packet_index] = {
                        "src_ip" : packet[IP].src,
                        "dst_ip" : packet[IP].dst,
                        "src_mac" : packet[Ether].src,
                        "dst_mac" : packet[Ether].dst,
                        "payload" : packet[Raw].load,
                        "flags": packet[TCP].flags
                    }
                else: 
                    all_packets_for_infected_ip[packet_index] = {
                        "src_ip" : packet[IP].src,
                        "dst_ip" : packet[IP].dst,
                        "src_mac" : packet[Ether].src,
                        "dst_mac" : packet[Ether].dst,
                        "payload" : None,
                        "flags": packet[TCP].flags
                    }
                packet_index += 1

    return all_packets_for_infected_ip

def detect_heartbeat(packet_dictionary):
    """
    Detects:
    - Heartbeat: packets ending in 00 00
    - FIN / Reset flags: teardown of TCP connection
    """
    heartbeat_counter = 0
    for packet_index, packet in packet_dictionary.items():
        flags = packet.get("flags", "")
        payload = packet.get("payload", b"")

        if "F" in flags:
            print(f"Fin flag found, sent from {packet.get('src_ip')}")
            if heartbeat_counter != 0:
                print (f"Heartbeats before this FIN Flag: {heartbeat_counter}\n")
                heartbeat_counter = 0
            else: 
                print (f"No heartbeat before this Fin Flag\n")
        
        if "R" in flags:
            print(f"Reset flag found, sent from {packet.get('src_ip')} to {packet.get('dst_ip')}")

        if isinstance(payload, bytes) and len(payload) >= 2 and payload[-2:] == b'\x00\x00':
            heartbeat_counter += 1

    print (f"Heartbeats since start of this pcap / last FIN Flag: {heartbeat_counter}")

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python3 detect_mirai_heartbeat.py <path/to/pcap_directory> <IP-Address of infected device> <IP-Adress of the C2 Server>")
    else:
        pcap_dir = sys.argv[1]
        infected_device_ip = sys.argv[2]
        c2_server_ip = sys.argv[3]

         # We only want to look at the 5 youngest pcaps.
        pcap_files = [
            os.path.join(pcap_dir, f) 
            for f in os.listdir(pcap_dir) 
            if f.endswith(".pcap")
        ]

        pcap_files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        pcap_files = pcap_files[:5]


        for filename in pcap_files:
            if filename.endswith(".pcap"):
                full_path = os.path.join(pcap_dir, filename)
                print (f"Looking for Heartbeat in:{filename}\n")
                try:
                    packets_for_ip = get_all_packets(full_path, infected_device_ip, c2_server_ip)
                    if packets_for_ip:
                        detect_heartbeat(packets_for_ip)
                    print("-" * 50)

                except Exception as e:
                    print(f"[{filename}] Error processing file: {e}")