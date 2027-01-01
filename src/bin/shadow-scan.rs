//! Scans the shadow stacks of other processes for return addresses into memory that no longer exists.
//!
//! Read only. Threads are not suspended, so a thread that is running during the scan can give stale data.

use std::collections::BTreeMap;
use std::ffi::c_void;

type Handle = *mut c_void;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Region {
    base: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition: u16,
    size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    pid: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    priority: i32,
    flags: u32,
    exe: [u16; 260],
}

#[repr(C)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    tid: u32,
    pid: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Process32FirstW(s: Handle, e: *mut ProcessEntry) -> i32;
    fn Process32NextW(s: Handle, e: *mut ProcessEntry) -> i32;
    fn Thread32First(s: Handle, e: *mut ThreadEntry) -> i32;
    fn Thread32Next(s: Handle, e: *mut ThreadEntry) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn OpenThread(access: u32, inherit: i32, tid: u32) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
    fn GetProcessMitigationPolicy(p: Handle, policy: i32, buf: *mut u32, len: usize) -> i32;
    fn IsWow64Process(p: Handle, wow: *mut i32) -> i32;
    fn VirtualQueryEx(p: Handle, addr: usize, info: *mut Region, len: usize) -> usize;
    fn ReadProcessMemory(p: Handle, addr: usize, buf: *mut u64, len: usize, read: *mut usize) -> i32;
    fn InitializeContext2(buf: *mut u8, flags: u32, ctx: *mut *mut c_void, len: *mut u32, mask: u64) -> i32;
    fn SetXStateFeaturesMask(ctx: *mut c_void, mask: u64) -> i32;
    fn LocateXStateFeature(ctx: *mut c_void, feature: u32, len: *mut u32) -> *const u64;
    fn GetThreadContext(t: Handle, ctx: *mut c_void) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlGetUnloadEventTraceEx(size: *mut *const u32, count: *mut *const u32, trace: *mut *const usize);
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_FREE: u32 = 0x10000;
const MEM_PRIVATE: u32 = 0x20000;
const PAGE_READONLY: u32 = 0x02;
const CET_U: u32 = 11;

struct Owned(Handle);

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn query(p: Handle, addr: usize) -> Option<Region> {
    let mut r = Region::default();
    (unsafe { VirtualQueryEx(p, addr, &mut r, size_of::<Region>()) } != 0).then_some(r)
}

struct Unloaded {
    base: usize,
    size: usize,
    name: String,
}

/// The DLLs the process unloaded most recently, from the list ntdll keeps. ntdll has one address per boot.
fn unloaded_dlls(p: Handle) -> Vec<Unloaded> {
    let (mut size, mut count, mut trace) = (std::ptr::null(), std::ptr::null(), std::ptr::null());
    let (size, count) = unsafe {
        RtlGetUnloadEventTraceEx(&mut size, &mut count, &mut trace);
        (*size as usize, *count as usize)
    };
    let mut array = 0u64;
    let mut buf = vec![0u64; (size * count).div_ceil(8)];
    let ok = unsafe {
        ReadProcessMemory(p, trace as usize, &mut array, 8, &mut 0) != 0
            && array != 0
            && ReadProcessMemory(p, array as usize, buf.as_mut_ptr(), size * count, &mut 0) != 0
    };
    if !ok {
        return Vec::new();
    }
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, size * count) };
    let word = |e: &[u8], at: usize| usize::from_le_bytes(e[at..at + 8].try_into().unwrap());
    bytes
        .chunks_exact(size)
        .filter(|e| word(e, 0) != 0)
        .map(|e| {
            // BaseAddress, SizeOfImage, Sequence, TimeDateStamp, CheckSum, ImageName[32]
            let name: Vec<u16> = e[28..92].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
            Unloaded { base: word(e, 0), size: word(e, 8), name: String::from_utf16_lossy(&name) }
        })
        .collect()
}

/// The thread's user shadow stack pointer, from the CET_U part of its saved state.
fn shadow_pointer(tid: u32) -> Option<usize> {
    let thread = unsafe { OpenThread(0x0008 | 0x0040, 0, tid) };
    if thread.is_null() {
        return None;
    }
    let thread = Owned(thread);
    let (flags, mask) = (0x0010_0040, 1u64 << CET_U);
    let (mut ctx, mut len) = (std::ptr::null_mut(), 0);
    unsafe {
        InitializeContext2(std::ptr::null_mut(), flags, &mut ctx, &mut len, mask);
        let mut buf = vec![0u8; len as usize];
        if InitializeContext2(buf.as_mut_ptr(), flags, &mut ctx, &mut len, mask) == 0
            || SetXStateFeaturesMask(ctx, mask) == 0
            || GetThreadContext(thread.0, ctx) == 0
        {
            return None;
        }
        let mut size = 0;
        let cet = LocateXStateFeature(ctx, CET_U, &mut size);
        // XSAVE_CET_U_FORMAT: IA32_U_CET, then IA32_PL3_SSP.
        (!cet.is_null() && size >= 16).then(|| cet.add(1).read_unaligned() as usize).filter(|&p| p != 0)
    }
}

#[derive(Default)]
struct Report {
    threads: usize,
    read: usize,
    live: usize,
    leftovers: usize,
    live_vanished: usize,
    vanished: Vec<(u32, u64)>,
}

fn scan(p: Handle, tids: &[u32]) -> Report {
    let mut r = Report { threads: tids.len(), ..Default::default() };
    let mut entries = Vec::new();
    for &tid in tids {
        let Some(ssp) = shadow_pointer(tid) else { continue };
        let Some(m) = query(p, ssp) else { continue };
        if (m.state, m.protect, m.kind) != (MEM_COMMIT, PAGE_READONLY, MEM_PRIVATE) || ssp % 8 != 0 {
            continue;
        }
        let mut buf = vec![0u64; m.size / 8];
        let mut got = 0;
        if unsafe { ReadProcessMemory(p, m.base, buf.as_mut_ptr(), m.size, &mut got) } == 0 {
            continue;
        }
        r.read += 1;
        let split = (ssp - m.base) / 8;
        entries.extend(buf.iter().enumerate().filter(|(_, v)| **v != 0).map(|(i, &v)| (tid, i >= split, v)));
    }
    for (tid, live, v) in entries {
        if live { r.live += 1 } else { r.leftovers += 1 }
        if !(0x1_0000..0x7FFF_FFFE_0000).contains(&v) {
            continue;
        }
        let Some(target) = query(p, v as usize) else { continue };
        if target.state == MEM_FREE {
            if live { r.live_vanished += 1 } else { r.vanished.push((tid, v)) }
        }
    }
    r
}

fn processes() -> (BTreeMap<u32, String>, BTreeMap<u32, Vec<u32>>) {
    let (mut names, mut threads) = (BTreeMap::new(), BTreeMap::<u32, Vec<u32>>::new());
    unsafe {
        let s = Owned(CreateToolhelp32Snapshot(0x2 | 0x4, 0));
        let mut e: ProcessEntry = std::mem::zeroed();
        e.size = size_of::<ProcessEntry>() as u32;
        let mut ok = Process32FirstW(s.0, &mut e);
        while ok != 0 {
            let end = e.exe.iter().position(|&c| c == 0).unwrap_or(260);
            names.insert(e.pid, String::from_utf16_lossy(&e.exe[..end]));
            ok = Process32NextW(s.0, &mut e);
        }
        let mut t: ThreadEntry = std::mem::zeroed();
        t.size = size_of::<ThreadEntry>() as u32;
        let mut ok = Thread32First(s.0, &mut t);
        while ok != 0 {
            threads.entry(t.pid).or_default().push(t.tid);
            ok = Thread32Next(s.0, &mut t);
        }
    }
    (names, threads)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verbose = args.iter().any(|a| a == "-v");
    let all = args.iter().any(|a| a == "--all");
    let wanted: Vec<u32> = args.iter().filter_map(|a| a.parse().ok()).collect();
    if !all && wanted.is_empty() {
        println!("usage: shadow-scan [-v] <pid>... | --all");
        std::process::exit(1);
    }

    let (names, threads) = processes();
    let me = std::process::id();
    let pids: Vec<u32> = if all { names.keys().copied().filter(|&p| p != 0 && p != me).collect() } else { wanted };
    let (mut denied, mut unprotected, mut wow) = (0, 0, 0);

    println!("{:>7} {:<26}{:>9}{:>7}{:>11}{:>10}{:>10}{:>13}", "pid", "process", "threads", "live", "leftovers", "vanished", "old DLL", "unexplained");
    for pid in pids {
        let name = names.get(&pid).map_or("?", |s| s);
        let h = unsafe { OpenProcess(0x0400 | 0x0010, 0, pid) };
        if h.is_null() {
            denied += 1;
            if !all { println!("{pid:>7} {name:<26} cannot open, error {}", unsafe { GetLastError() }); }
            continue;
        }
        let p = Owned(h);
        let (mut policy, mut is_wow) = (0u32, 0);
        unsafe {
            GetProcessMitigationPolicy(p.0, 15, &mut policy, 4);
            IsWow64Process(p.0, &mut is_wow);
        }
        if policy & 1 == 0 {
            unprotected += 1;
            if !all { println!("{pid:>7} {name:<26} no user shadow stack"); }
            continue;
        }
        if is_wow != 0 {
            wow += 1;
            if !all { println!("{pid:>7} {name:<26} 32-bit, not supported"); }
            continue;
        }
        let r = scan(p.0, threads.get(&pid).map_or(&[][..], |v| v));
        let dlls = unloaded_dlls(p.0);
        let owner = |v: u64| dlls.iter().find(|d| (d.base..d.base + d.size).contains(&(v as usize))).map(|d| d.name.as_str());
        let explained = r.vanished.iter().filter(|h| owner(h.1).is_some()).count();
        println!("{pid:>7} {name:<26}{:>9}{:>7}{:>11}{:>10}{:>10}{:>13}",
            format!("{}/{}", r.read, r.threads), r.live, r.leftovers, r.vanished.len(), explained, r.vanished.len() - explained);
        if r.live_vanished > 0 {
            println!("{:>8}{} live entries point to missing memory, the thread was probably running", "", r.live_vanished);
        }
        if verbose {
            let mut pages = BTreeMap::<(u32, u64, &str), usize>::new();
            for &(t, v) in &r.vanished {
                *pages.entry((t, v & !0xFFF, owner(v).unwrap_or("unexplained"))).or_default() += 1;
            }
            pages.iter().for_each(|((t, page, who), n)| println!("{:>8}thread {t}: {n} into page {page:#x} ({who})", ""));
        }
    }
    if all {
        println!("skipped: {denied} could not be opened, {unprotected} without a shadow stack, {wow} 32-bit");
    }
}
