#[derive(Debug)]
pub struct MacIpStats {
    pub mac_address: String,
    pub ip_address: String,
    pub packet_count: u64,
    pub ddos_targets: Vec<(u32, u64)>,
    pub pps: f64,
    pub ddos_detected: bool,
}

/*
#[derive(Debug)]
pub struct FolderStats {
    pub folder_name: String,
    pub stats: Vec<MacIpStats>,
}
*/
