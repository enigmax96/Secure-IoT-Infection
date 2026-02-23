mod csv_writer;
mod models;
mod utils;
mod analyzer;

use csv_writer::CsvWriter;
use utils::{list_folders, list_pcap_files};
use analyzer::{analyze_pcap, counts_to_vec};
use std::collections::HashMap;

/*
Main program entry point

- Iterates folders of pcap files
- Analyzes packets per (MAC, IP)
- Periodically prunes low-traffic destination IPs
- Outputs summarized results to CSV
*/
fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() != 2 {
        eprintln!("Usage: {} <directory_to_analyze>", args[0]);
        std::process::exit(1);
    }

    let base_dir = &args[1];
    let csv_path = "./results/mac_stats.csv";

    std::fs::create_dir_all("./results").unwrap();

    let mut writer = CsvWriter::new(csv_path).expect("Failed to create CSV file");

    match list_folders(base_dir) {
        Ok(folders) => {
            for folder in folders {
                let folder_name = folder.file_name().unwrap().to_string_lossy();
                println!("Processing folder: {}", folder_name);

                match list_pcap_files(&folder) {
                    Ok(pcaps) => {
                        let mut total_counts: HashMap<([u8; 6], u32), (u64, f64, f64)> = HashMap::new();
                        let mut dest_counts: HashMap<([u8; 6], u32), HashMap<u32, (u64, HashMap<u64, u64>)>> = HashMap::new();
                        let mut global_packet_count = 0;


                        for pcap_path in pcaps {
                            analyze_pcap(&pcap_path, &mut total_counts, &mut dest_counts, &mut global_packet_count,);
                        }

                        let stats = counts_to_vec(&total_counts, &dest_counts);

                        for stat in stats {
                            writer
                                .write_row(
                                    &folder_name,
                                    &stat.mac_address,
                                    &stat.ip_address,
                                    stat.packet_count,
                                    &stat.ddos_targets,
                                    stat.pps,
                                    stat.ddos_detected,
                                )
                                .unwrap();
                        }

                    }
                    Err(e) => eprintln!("  Error reading folder: {}", e),
                }
            }
        }
        Err(e) => eprintln!("Error: {}", e),
    }
}
