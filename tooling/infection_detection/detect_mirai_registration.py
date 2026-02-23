#!/usr/bin/env python3
"""
Runs over a directory of pcaps looking for registraion_format in the packets of the infected device.
device sends 'syn' (e.g. 00000001), server answers "syn_ack", device answers "ack" (00) 
Usage: python3 detect_mirai_registration.py <path/to/pcap_directory> <IP-Address of infected device> <Registration Payload e.g. 00000001>
"""

import os
import sys
from scapy.all import rdpcap, Ether, IP, TCP, Raw

def get_packets_for_ip(pcap_file, infected_ip_address, registration_format):
    """
    Stores all packet of a given ip in a dictionary with an incremental key 
    and {src_ip, dst_ip, src_mac, dst_mac, payload} as value.
    """
    c2_server_ip = None
    packets = rdpcap(pcap_file)
    packet_index = 0
    all_packets_for_infected_ip = {}
    for i, packet in enumerate(packets):
        if packet.haslayer(Raw) and packet.haslayer(Ether) and packet.haslayer(IP) and packet.haslayer(TCP):
            if packet[IP].src == infected_ip_address or packet[IP].dst == infected_ip_address:
                all_packets_for_infected_ip[packet_index] = {
                    "src_ip" : packet[IP].src,
                    "dst_ip" : packet[IP].dst,
                    "src_mac" : packet[Ether].src,
                    "dst_mac" : packet[Ether].dst,
                    "payload" : packet[Raw].load
                }

                if packet[Raw].load[-4:] == registration_format:
                    c2_server_ip = packet[IP].dst
                    print(f"C2 found {c2_server_ip}")

                packet_index += 1
    if not c2_server_ip:
        print (f"No C2 found in {filename}")

    return all_packets_for_infected_ip, c2_server_ip

def remove_unwanted_packets_from_dict(dictionary, device_ip, c2_server_ip):
    """
    Keeps only the entries with source and destination ip from deviceip and c2ip.
    Add new incremental key to keep track of the sequence the packets were recorded.
    """
    new_dict = {}
    packet_index = 0
    for i, packet in dictionary.items():
        if (packet.get("src_ip") == device_ip and packet.get("dst_ip") == c2_server_ip) or (packet.get("src_ip") == c2_server_ip and packet.get("dst_ip") == device_ip):
            new_dict [packet_index] = packet
            packet_index += 1
    return new_dict
 
def detect_registration(packets_dict, registration_format, filename, c2_server_ip):
    """
    Looks for the registration fromat in the payload of all packets.
    If found: checks if the übernext packet has \x00 bytes in payload
    """
    registration_found = False
    for packet_index in packets_dict.keys():
        if packets_dict[packet_index].get("dst_ip") == c2_server_ip and packets_dict[packet_index].get("payload") == registration_format:
            print(f"[{filename}] Detected registration with {registration_format}")
            registration_ack = packets_dict[packet_index + 2]
            if registration_ack and registration_ack.get("payload")[-1:] == b'\x00':
                print(f"[{filename}] Registration confirmed with '00' (ack)")
                registration_found = True
            else:
                print(f"[{filename}] No ack found in the expected packet")
    if not registration_found:
        print(f"[{filename}] No registration found")

def string_to_bytes(hex_str):
    """
    Converts a HexString to Hex
    """
    if len(hex_str) % 2 != 0:
        hex_str = '0' + hex_str 
    return bytes.fromhex(hex_str)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python3 detect_mirai_registration.py <path/to/pcap_directory> <IP-Address of infected device> <Registration Payload e.g. 00000001>")
    else:
        pcap_dir = sys.argv[1]
        infected_device_ip = sys.argv[2]
        registration_format = string_to_bytes(sys.argv[3])
        registration_found = False

        # We only want to look at the 5 youngest pcaps.
        pcap_files = [
            os.path.join(pcap_dir, f) 
            for f in os.listdir(pcap_dir) 
            if f.endswith(".pcap")
        ]

        pcap_files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        pcap_files = pcap_files[:5]

        for full_path in pcap_files:
            filename = os.path.basename(full_path)
            try:
                print(f"Looking for Registration {registration_format} in {filename}")
                packets_for_ip, c2_server_ip = get_packets_for_ip(full_path, infected_device_ip, registration_format)

                if c2_server_ip:
                    test = remove_unwanted_packets_from_dict(packets_for_ip, infected_device_ip, c2_server_ip)
                    detect_registration(test, registration_format, filename, c2_server_ip)
                    registration_found = True
                else: 
                    print(f"No Registration found in {filename}")

                print("-" * 50)
            except Exception as e:
                print(f"[{filename}] Error processing file: {e}")
        
        if not registration_found:
            print(f"No Registration detected in {pcap_dir}")
        else:
            print(f"Registration found in {pcap_dir}. {c2_server_ip=}")
