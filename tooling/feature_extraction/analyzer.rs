/*
Analyze a pcap file to track for each (MAC, IP):
- Packet Count of all Destination IPs, that have received > THRESHHOLD packets/ second
- Packets / second 
*/

use std::collections::HashMap;
use std::path::Path;
use pcap::Capture;
use crate::models::MacIpStats;


/*
Analyze a .pcap file and extract packet-level statistics

Tracks:
- Total packet count, first and last timestamp per (MAC, IP) tuple
- Per-destination IP packet counts, if that IP received more than THRESHHOLD packets / second
- Periodically prunes low-traffic destination IPs to reduce RAM

# Arguments
* `pcap_path` - Path to the .pcap file
* `total_counts` - Map of (MAC, IP) to (packet count, first_ts, last_ts)
* `dest_counts` - Map of (MAC, IP) to destination IP counts
* `global_packet_count` - Global running counter across all packets
*/
pub fn analyze_pcap(
    pcap_path: &Path,
    total_counts: &mut HashMap<([u8; 6], u32), (u64, f64, f64)>,
    dest_counts: &mut HashMap<([u8; 6], u32), HashMap<u32, (u64, HashMap<u64, u64>)>>,
    global_packet_count: &mut u64,
) {
    let mut cap = match Capture::from_file(pcap_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("    Failed to open pcap: {}", e);
            return;
        }
    };

    while let Ok(packet) = cap.next_packet() {
        let data = packet.data;

        if data.len() < 14 {
            continue;
        }

        let ethertype = u16::from_be_bytes([data[12], data[13]]);

        if ethertype != 0x0800 || data.len() < 34 {
            continue; // Not IPv4
        }

        let src_mac = [data[6], data[7], data[8], data[9], data[10], data[11]];

        let src_ip = u32::from_be_bytes([data[26], data[27], data[28], data[29]]);

        let dest_ip = u32::from_be_bytes([data[30], data[31], data[32], data[33]]);

        let key = (src_mac, src_ip);

        let ts = packet.header.ts.tv_sec as f64 + (packet.header.ts.tv_usec as f64 / 1_000_000.0);

        let ts_seconds = packet.header.ts.tv_sec as u64;

        let dest_map = dest_counts.entry(key).or_insert_with(HashMap::new);
        let (total_count, time_map) = dest_map.entry(dest_ip).or_insert_with(|| (0, HashMap::new()));
        *total_count += 1;
        *time_map.entry(ts_seconds).or_insert(0) += 1;




        total_counts
            .entry(key)
            .and_modify(|(count, first_ts, last_ts)| {
                *count += 1;
                if ts < *first_ts {
                    *first_ts = ts;
                }
                if ts > *last_ts {
                    *last_ts = ts;
                }
            })
            .or_insert((1, ts, ts));

        *global_packet_count += 1;

        let cleanup_interval = 1_000_000;
        let min_track_packets = 20;

        if *global_packet_count % cleanup_interval == 0 {
            dest_counts.retain(|_key, dest_map| {
                dest_map.retain(|_dest_ip, (total_count, _)| *total_count >= min_track_packets);

                !dest_map.is_empty()
            });
        }
    

    }
}

/*
Convert accumulated counters into summarized `MacIpStats` entries

Filters:
- Destination IPs with < 10 packets excluded
- Only includes dest IPs exceeding DDoS PPS threshold

# Arguments
* `total_counts` - Total counts and timestamps per (MAC, IP)
* `dest_counts` - Destination IP packet counts per (MAC, IP)

# Returns
* Vector of `MacIpStats` for CSV output
*/
pub fn counts_to_vec(
    total_counts: &HashMap<([u8; 6], u32), (u64, f64, f64)>,
    dest_counts: &HashMap<([u8; 6], u32), HashMap<u32, (u64, HashMap<u64, u64>)>>,
) -> Vec<MacIpStats> {
    let mut stats = Vec::new();

    for ((mac, ip), (total, first_ts, last_ts)) in total_counts {
        let duration = (last_ts - first_ts).max(1.0);
        let pps = (*total as f64) / duration;
        let spike_threshold = 1000;

        let ddos_targets = if let Some(dest_map) = dest_counts.get(&(*mac, *ip)) {
            dest_map
                .iter()
                .filter_map(|(dest_ip, (total_count, time_map))| {
                    let max_per_second = time_map.values().max().copied().unwrap_or(0);
                    if max_per_second >= spike_threshold {
                        Some((*dest_ip, *total_count))  // Output total count for dest IP
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            Vec::new()
        };


        let mac_string = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );

        let ip_string = format!(
            "{}.{}.{}.{}",
            (ip >> 24) & 0xff,
            (ip >> 16) & 0xff,
            (ip >> 8) & 0xff,
            ip & 0xff
        );

        let ddos_detected = !ddos_targets.is_empty();

        stats.push(MacIpStats {
            mac_address: mac_string,
            ip_address: ip_string,
            packet_count: *total,
            ddos_targets,
            pps,
            ddos_detected,
        });
    }

    stats
}
