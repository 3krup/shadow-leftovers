//! Finds return addresses into vanished code in a memory dump, with no access to the live process.
//!
//! write <pid> <file>     full process dump
//! read <file>            analyze a process dump
//! live <file>            live kernel dump with user pages (admin)
//! find <file> <hex>...   pages of any dump that hold these 8-byte values

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::io::AsRawHandle;

type Handle = *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn GetLastError() -> u32;
}

#[link(name = "dbghelp")]
extern "system" {
    fn MiniDumpWriteDump(p: Handle, pid: u32, f: Handle, kind: u32, a: Handle, b: Handle, c: Handle) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlAdjustPrivilege(privilege: u32, enable: u8, thread: u8, old: *mut u8) -> i32;
    fn NtSystemDebugControl(cmd: u32, input: *const c_void, len: u32, out: Handle, out_len: u32, ret: *mut u32) -> i32;
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_FREE: u32 = 0x10000;
const MEM_PRIVATE: u32 = 0x20000;
const PAGE_READONLY: u32 = 0x02;

struct Region {
    base: u64,
    size: u64,
    state: u32,
    protect: u32,
    kind: u32,
}

struct Dump {
    file: File,
    streams: BTreeMap<u32, (u64, usize)>,
    memory: Vec<(u64, u64, u64)>,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl Dump {
    fn open(path: &str) -> std::io::Result<Self> {
        let mut d = Dump { file: File::open(path)?, streams: BTreeMap::new(), memory: Vec::new() };
        let header = d.bytes(0, 32)?;
        assert!(&header[..4] == b"MDMP", "not a process dump");
        let (count, rva) = (u32_at(&header, 8) as usize, u32_at(&header, 12) as u64);
        for e in d.bytes(rva, count * 12)?.chunks(12) {
            d.streams.insert(u32_at(e, 0), (u32_at(e, 8) as u64, u32_at(e, 4) as usize));
        }
        // Memory64List: count, file offset of the first range, then (address, size) pairs.
        if let Some(b) = d.stream(9)? {
            let mut at = u64_at(&b, 8);
            for r in b[16..].chunks_exact(16) {
                d.memory.push((u64_at(r, 0), u64_at(r, 8), at));
                at += u64_at(r, 8);
            }
        }
        Ok(d)
    }

    fn bytes(&mut self, at: u64, len: usize) -> std::io::Result<Vec<u8>> {
        let mut b = vec![0; len];
        self.file.seek(SeekFrom::Start(at))?;
        self.file.read_exact(&mut b)?;
        Ok(b)
    }

    fn stream(&mut self, kind: u32) -> std::io::Result<Option<Vec<u8>>> {
        match self.streams.get(&kind).copied() {
            Some((at, len)) => self.bytes(at, len).map(Some),
            None => Ok(None),
        }
    }

    fn read(&mut self, addr: u64, len: u64) -> Option<Vec<u8>> {
        let &(base, _, at) = self.memory.iter().find(|m| addr >= m.0 && addr + len <= m.0 + m.1)?;
        self.bytes(at + addr - base, len as usize).ok()
    }

    fn name(&mut self, rva: u32) -> String {
        let read = |d: &mut Self| {
            let len = u32_at(&d.bytes(rva as u64, 4)?, 0) as usize;
            d.bytes(rva as u64 + 4, len)
        };
        let raw = read(self).unwrap_or_default();
        let wide: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&wide).rsplit('\\').next().unwrap_or("").to_string()
    }
}

fn analyze(path: &str) -> std::io::Result<()> {
    let mut d = Dump::open(path)?;
    let Some(info) = d.stream(16)? else {
        println!("{path}: no memory map in this dump, cannot tell which memory was missing");
        return Ok(());
    };
    let regions: Vec<Region> = info[u32_at(&info, 0) as usize..]
        .chunks_exact(u32_at(&info, 4) as usize)
        .map(|e| Region { base: u64_at(e, 0), size: u64_at(e, 24), state: u32_at(e, 32), protect: u32_at(e, 36), kind: u32_at(e, 40) })
        .collect();
    let modules: Vec<(u64, u64)> = d.stream(4)?.map_or(Vec::new(), |b| {
        b[4..].chunks_exact(108).map(|m| (u64_at(m, 0), u32_at(m, 8) as u64)).collect()
    });
    let mut unloaded = Vec::new();
    if let Some(b) = d.stream(14)? {
        for e in b[u32_at(&b, 0) as usize..].chunks_exact(u32_at(&b, 4) as usize) {
            unloaded.push((u64_at(e, 0), u32_at(e, 8) as u64, d.name(u32_at(e, 20))));
        }
    }
    let threads = d.stream(3)?.map_or(0, |b| u32_at(&b, 0));
    let inside = |v: u64, list: &[(u64, u64)]| list.iter().any(|m| v >= m.0 && v < m.0 + m.1);
    let free = |v: u64| {
        let i = regions.partition_point(|r| r.base <= v);
        i > 0 && regions[i - 1].state == MEM_FREE && v < regions[i - 1].base + regions[i - 1].size
    };

    // The dump doesn't say where shadow stacks are. They are private, read-only, hold nothing but addresses,
    // and start with the calls that launched the thread. Those first calls are the highest entries.
    let (mut stacks, mut entries, mut dll, mut unexplained) = (0, 0, 0, BTreeMap::<u64, usize>::new());
    let mut names = BTreeMap::<String, usize>::new();
    for r in regions.iter().filter(|r| (r.state, r.protect, r.kind) == (MEM_COMMIT, PAGE_READONLY, MEM_PRIVATE)) {
        let Some(raw) = d.read(r.base, r.size) else { continue };
        let values: Vec<u64> = raw.chunks_exact(8).map(|c| u64_at(c, 0)).filter(|&v| v != 0).collect();
        let addresses = values.iter().filter(|&&v| v > 0xFFFF && v < 0x7FFF_FFFE_0000).count();
        let starts_in_dll = values.iter().rev().take(2).filter(|&&v| inside(v, &modules)).count() == 2;
        if !starts_in_dll || addresses * 10 < values.len() * 9 {
            continue;
        }
        stacks += 1;
        entries += values.len();
        for v in values.into_iter().filter(|&v| v > 0xFFFF && v < 0x7FFF_FFFE_0000 && free(v)) {
            match unloaded.iter().find(|u| v >= u.0 && v < u.0 + u.1) {
                Some(u) => { dll += 1; *names.entry(u.2.clone()).or_default() += 1 }
                None => *unexplained.entry(v & !0xFFF).or_default() += 1,
            }
        }
    }
    println!("{path}: {threads} threads, {stacks} shadow stacks, {entries} entries, {dll} in unloaded DLLs, {} unexplained",
        unexplained.values().sum::<usize>());
    names.iter().for_each(|(n, c)| println!("    {c} into {n}"));
    unexplained.iter().for_each(|(p, c)| println!("    {c} into missing page {p:#x}"));
    Ok(())
}

fn write(pid: u32, path: &str) -> std::io::Result<()> {
    let f = File::create(path)?;
    // FullMemory | UnloadedModules | FullMemoryInfo | ThreadInfo
    let kind = 0x2 | 0x20 | 0x800 | 0x1000;
    let nul = std::ptr::null_mut();
    let ok = unsafe {
        let p = OpenProcess(0x0400 | 0x0010 | 0x0040, 0, pid);
        !p.is_null() && MiniDumpWriteDump(p, pid, f.as_raw_handle(), kind, nul, nul, nul) != 0
    };
    println!("dump of {pid}: {}", if ok { "written".into() } else { format!("failed, error {:#x}", unsafe { GetLastError() }) });
    Ok(())
}

#[repr(C)]
struct LiveDump {
    version: u32,
    code: u32,
    parameters: [usize; 4],
    file: Handle,
    cancel: Handle,
    flags: u32,
    add_pages: u32,
}

fn live(path: &str) -> std::io::Result<()> {
    let f = File::create(path)?;
    // Flag 4 asks for user pages, which the kernel only allows with kernel debugging enabled.
    let c = LiveDump { version: 1, code: 0x161, parameters: [0; 4], file: f.as_raw_handle(), cancel: std::ptr::null_mut(), flags: 4, add_pages: 0 };
    let status = unsafe {
        RtlAdjustPrivilege(20, 1, 0, &mut 0);
        NtSystemDebugControl(37, &c as *const _ as _, size_of::<LiveDump>() as u32, std::ptr::null_mut(), 0, &mut 0)
    };
    println!("live dump: status {status:#x}, {} bytes", f.metadata()?.len());
    Ok(())
}

fn find(path: &str, wanted: &[u64]) -> std::io::Result<()> {
    let mut f = std::io::BufReader::with_capacity(1 << 22, File::open(path)?);
    let (mut page, mut at) = (vec![0u8; 4096], 0u64);
    while f.read_exact(&mut page).is_ok() {
        let values = page.chunks_exact(8).map(|c| u64_at(c, 0)).filter(|&v| v != 0);
        let (mut hits, mut high, mut total) = (0, 0, 0);
        for v in values {
            total += 1;
            hits += wanted.contains(&v) as u32;
            high += (0x7FF0_0000_0000..0x7FFF_FFFF_0000).contains(&v) as u32;
        }
        if hits > 0 {
            println!("offset {at:#x}: {hits} hits, {high} image addresses, {total} non-zero values");
        }
        at += 4096;
    }
    println!("searched {} MB", at >> 20);
    Ok(())
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match args[..] {
        ["write", pid, path] => write(pid.parse().expect("pid"), path),
        ["read", ref paths @ ..] if !paths.is_empty() => paths.iter().try_for_each(|p| analyze(p)),
        ["live", path] => live(path),
        ["find", path, ref values @ ..] if !values.is_empty() => {
            let values: Vec<u64> = values.iter().map(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).expect("hex value")).collect();
            find(path, &values)
        }
        _ => {
            println!("usage: shadow-dump write <pid> <file> | read <file>... | live <file> | find <file> <hex>...");
            std::process::exit(1);
        }
    }
}
