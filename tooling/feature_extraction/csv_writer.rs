use std::fs::{File, OpenOptions};
use std::io::{Write, Result};

/*
Handles writing analysis results to a CSV file
*/
pub struct CsvWriter {
    file: File,
}

impl CsvWriter {
    /*
    Create or open the CSV file, adds header if file is new
    */
    pub fn new(path: &str) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;

        if file.metadata()?.len() == 0 {
            writeln!(&file, "folder_name,mac_address,ip_address,packet_count,ddos_to_packets_count,pps,ddos_detected")?;
        }

        Ok(Self { file })
    }
    
    /*
    Write one row of results to the CSV
    
    # Arguments
    * `folder_name` - Name of the analyzed folder
    * `mac` - Source MAC address as string
    * `ip` - Source IP address as string
    * `count` - Total packet count from MAC/IP tuple
    * `ddos_targets` - Destination IPs and counts flagged as DDoS targets
    * `pps` - Packets per second sent by the MAC/IP
    * `ddos_detected` - Boolean flag for overall DDoS detection
    */
    pub fn write_row(
        &mut self,
        folder_name: &str,
        mac: &str,
        ip: &str,
        count: u64,
        ddos_targets: &Vec<(u32, u64)>,
        pps: f64,
        ddos_detected: bool,
    ) -> Result<()> {
        let formatted_ddos = ddos_targets
            .iter()
            .map(|(dest_ip, pkt_count)| format!(
                "{}|{}",
                Self::u32_to_ip(*dest_ip),
                pkt_count
            ))
            .collect::<Vec<_>>()
            .join(" ; ");

        writeln!(
            &mut self.file,
            "{},{},{},{},{},{},{}",
            folder_name, mac, ip, count, formatted_ddos, pps, ddos_detected
        )?;
        Ok(())
    }


    /*
    Convert a u32 IP to human-readable dotted decimal format    
    */
    fn u32_to_ip(ip: u32) -> String {
        format!(
            "{}.{}.{}.{}",
            (ip >> 24) & 0xff,
            (ip >> 16) & 0xff,
            (ip >> 8) & 0xff,
            ip & 0xff
        )
    } 
}

