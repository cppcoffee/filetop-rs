//! BPF skeleton wiring and raw map reads.

use anyhow::{anyhow, Result};
use libbpf_rs::{
    skel::{OpenSkel, Skel, SkelBuilder},
    Map, MapCore, MapFlags, MapHandle, ProgramMut,
};
use std::collections::HashMap;
use std::mem::MaybeUninit;

pub mod skel {
    include!(concat!(env!("OUT_DIR"), "/filetop.skel.rs"));
}
use skel::FiletopSkelBuilder;

#[repr(C)]
pub struct KeyT {
    pub pid: u32,
    pub inode_lo: u32,
    pub dev: u32,
}

#[derive(Clone, Copy)]
pub struct BpfVal {
    pub r: u64,
    pub w: u64,
    pub reads: u64,
    pub writes: u64,
    pub comm: [u8; 16],
    pub name: [u8; 48],
}

impl Default for BpfVal {
    fn default() -> Self {
        Self {
            r: 0,
            w: 0,
            reads: 0,
            writes: 0,
            comm: [0; 16],
            name: [0; 48],
        }
    }
}

/// Open, load, attach the BPF object and return a handle to the counts map.
/// Skips programs whose attach target is unavailable (defensive); bails if
/// nothing attached at all.
pub fn load_and_attach(targ_pid: i32) -> Result<(MapHandle, Vec<libbpf_rs::Link>)> {
    let mut obj = MaybeUninit::uninit();
    let open = FiletopSkelBuilder::default().open(&mut obj)?;
    open.maps.rodata_data.targ_pid = targ_pid;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        anyhow::bail!("failed to determine system page size");
    }
    open.maps.rodata_data.page_size = page_size as u64;
    let mut skel = open.load()?;

    let mut links: Vec<libbpf_rs::Link> = Vec::new();
    let mut attached = 0;
    let mut missing: Vec<String> = Vec::new();
    for prog in skel.object_mut().progs_mut() {
        let prog: ProgramMut = prog;
        match prog.attach() {
            Ok(l) => {
                links.push(l);
                attached += 1;
            }
            Err(e) => {
                missing.push(format!("{} ({})", prog.name().to_string_lossy(), e));
            }
        }
    }
    if attached == 0 {
        anyhow::bail!("no BPF programs attached; check capabilities and kernel BTF");
    }
    if !missing.is_empty() {
        eprintln!(
            "[!] {} program(s) skipped (target not available on this kernel):",
            missing.len()
        );
        for m in &missing {
            eprintln!("    - {m}");
        }
    }

    let counts: MapHandle = skel
        .object()
        .maps()
        .find(|m: &Map| m.name() == "counts")
        .map(|m| MapHandle::try_from(&m).map_err(anyhow::Error::from))
        .transpose()?
        .ok_or_else(|| anyhow!("counts map not found"))?;
    let _ = skel; // keep loaded object alive via its maps/links
    Ok((counts, links))
}

/// Snapshot the whole counts map. Layout: u64 rbytes, u64 wbytes, u64 reads,
/// u64 writes, char comm[16], char name[48] = 96 bytes.
pub fn read_map(m: &MapHandle) -> HashMap<RawKey, BpfVal> {
    let mut out = HashMap::new();
    let ks = std::mem::size_of::<KeyT>();
    for key_bytes in m.keys() {
        if key_bytes.len() != ks {
            continue;
        }
        let pid = u32::from_ne_bytes([key_bytes[0], key_bytes[1], key_bytes[2], key_bytes[3]]);
        let inode_lo = u32::from_ne_bytes([key_bytes[4], key_bytes[5], key_bytes[6], key_bytes[7]]);
        let dev = u32::from_ne_bytes([key_bytes[8], key_bytes[9], key_bytes[10], key_bytes[11]]);
        if let Ok(Some(v)) = m.lookup(&key_bytes, MapFlags::ANY) {
            if v.len() >= 32 {
                let r = u64::from_ne_bytes(v[0..8].try_into().unwrap());
                let w = u64::from_ne_bytes(v[8..16].try_into().unwrap());
                let reads = u64::from_ne_bytes(v[16..24].try_into().unwrap());
                let writes = u64::from_ne_bytes(v[24..32].try_into().unwrap());
                let mut comm = [0u8; 16];
                let mut name = [0u8; 48];
                if v.len() >= 48 {
                    let n = (v.len() - 32).min(16);
                    comm[..n].copy_from_slice(&v[32..32 + n]);
                }
                if v.len() >= 96 {
                    name.copy_from_slice(&v[48..96]);
                } else if v.len() > 48 {
                    let n = v.len() - 48;
                    name[..n].copy_from_slice(&v[48..48 + n]);
                }
                out.insert(
                    RawKey { pid, inode_lo, dev },
                    BpfVal {
                        r,
                        w,
                        reads,
                        writes,
                        comm,
                        name,
                    },
                );
            }
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RawKey {
    pub pid: u32,
    pub inode_lo: u32,
    pub dev: u32,
}

pub fn bytes_to_str(b: &[u8]) -> String {
    let nul = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..nul]).into_owned()
}

/// Resolve the full path of an open file from `/proc/<pid>/fd/`.
///
/// Kept as a small utility/test helper, but the main UI follows bcc `filetop`
/// and shows the dentry basename captured in BPF instead.
#[cfg(test)]
pub fn resolve_path(pid: u32, inode_lo: u32) -> Option<String> {
    let proc_dir = format!("/proc/{pid}");
    resolve_in_dir(&format!("{proc_dir}/fd"), inode_lo)
        .or_else(|| resolve_in_dir(&format!("{proc_dir}/map_files"), inode_lo))
}

#[cfg(test)]
fn resolve_in_dir(dir: &str, inode_lo: u32) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let link = entry.path();
        if let Ok(meta) = std::fs::metadata(&link) {
            if meta.file_type().is_file() && meta.ino() as u32 == inode_lo {
                return std::fs::read_link(link)
                    .ok()
                    .map(|path| path.to_string_lossy().into_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::resolve_path;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn resolves_open_fd_to_full_path() {
        let path =
            std::env::temp_dir().join(format!("filetop-rs-path-test-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let meta = file.metadata().unwrap();

        let resolved = resolve_path(std::process::id(), meta.ino() as u32);

        assert_eq!(resolved.as_deref(), path.to_str());
        drop(file);
        std::fs::remove_file(path).unwrap();
    }
}
