use std::fs;
use std::path::{Path, PathBuf};
use std::io;



/*
List all subdirectories of a given path
*/
pub fn list_folders<P: AsRef<Path>>(path: P) -> io::Result<Vec<PathBuf>> {
    let mut folders = Vec::new();

    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            folders.push(path);
        }
    }

    Ok(folders)
}

/*
List all pcap and pcapng files in a folder
*/
pub fn list_pcap_files<P: AsRef<Path>>(folder: P) -> io::Result<Vec<PathBuf>> {
    let mut pcaps = Vec::new();

    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            if let Some(ext) = path.extension() {
                if ext == "pcap" || ext == "pcapng" {
                    pcaps.push(path);
                }
            }
        }
    }

    Ok(pcaps)
}
