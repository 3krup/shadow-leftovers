#![allow(unused_unsafe)]
//! Do return addresses stay on the user shadow stack after the functions return?

use std::arch::asm;
use std::ffi::c_void;
use std::hint::black_box;

const SLOTS: usize = 32;
const DEPTH: u64 = 200;
const DEEP_SLOTS: usize = 256;

#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn GetProcessMitigationPolicy(p: *mut c_void, policy: i32, buf: *mut u32, len: usize) -> i32;
    fn VirtualQuery(addr: usize, info: *mut MemoryBasicInformation, len: usize) -> usize;
    fn VirtualProtect(addr: usize, len: usize, protect: u32, old: *mut u32) -> i32;
    fn WriteProcessMemory(p: *mut c_void, addr: usize, src: *const u64, len: usize, n: *mut usize) -> i32;
    fn GetLastError() -> u32;
    fn Sleep(ms: u32);
}

/// Shadow stack pointer, or 0 when the process has no shadow stack.
macro_rules! ssp {
    () => {{
        let p: usize;
        unsafe { asm!("xor eax, eax", "rdsspq rax", out("rax") p, options(nostack)) };
        p
    }};
}

/// Copies `$n` slots below the shadow stack pointer. Inline, because a call would overwrite them.
macro_rules! snapshot {
    ($dst:expr, $n:expr) => {
        unsafe {
            asm!(
                "rdsspq rsi",
                "lea rax, [rcx*8]",
                "sub rsi, rax",
                "rep movsq",
                inout("rcx") $n => _,
                inout("rdi") $dst => _,
                out("rsi") _,
                out("rax") _,
                options(nostack)
            )
        }
    };
}

mod compare;
mod vanished;

static mut LIVE: [u64; 3] = [0; 3];
static mut DEEP_RET: u64 = 0;

#[inline(never)]
fn a(x: u64) -> u64 {
    black_box(b(black_box(x))) + 1
}

#[inline(never)]
fn b(x: u64) -> u64 {
    black_box(c(black_box(x))) + 2
}

/// Records the three live entries while the chain is still running.
#[inline(never)]
fn c(x: u64) -> u64 {
    let p = ssp!() as *const u64;
    unsafe {
        LIVE[2] = p.read_volatile();
        LIVE[1] = p.add(1).read_volatile();
        LIVE[0] = p.add(2).read_volatile();
    }
    black_box(x) + 3
}

#[inline(never)]
fn d(x: u64) -> u64 {
    black_box(x) + 4
}

#[inline(never)]
fn deep(n: u64) -> u64 {
    if n == 0 {
        unsafe { DEEP_RET = (ssp!() as *const u64).read_volatile() };
        return 0;
    }
    black_box(deep(black_box(n - 1))) + 1
}

fn region(addr: usize) -> MemoryBasicInformation {
    let mut m = MemoryBasicInformation::default();
    unsafe { VirtualQuery(addr, &mut m, size_of::<MemoryBasicInformation>()) };
    m
}

#[inline(never)]
fn chain_test() {
    let (mut before, mut after, mut after_d) = ([0u64; SLOTS], [0u64; SLOTS], [0u64; SLOTS]);
    let (p0, p1, p2) = (before.as_mut_ptr(), after.as_mut_ptr(), after_d.as_mut_ptr());

    snapshot!(p0, SLOTS);
    black_box(a(black_box(1)));
    snapshot!(p1, SLOTS);
    black_box(d(black_box(1)));
    snapshot!(p2, SLOTS);

    let live = unsafe { LIVE };
    println!("\n[1] main -> A -> B -> C, then all three return");
    println!("{:<14}{:>18}{:>18}{:>18}{:>18}", "slot", "before", "live in C", "after return", "after D");
    for (i, name) in ["back to main", "back to A", "back to B"].iter().enumerate() {
        let s = SLOTS - 1 - i;
        println!("{name:<14}{:>#18x}{:>#18x}{:>#18x}{:>#18x}", before[s], live[i], after[s], after_d[s]);
    }
    let count = |snap: &[u64]| (0..3).filter(|&i| snap[SLOTS - 1 - i] == live[i]).count();
    println!("matching the live entries: before {}/3, after return {}/3, after D {}/3",
        count(&before), count(&after), count(&after_d));
}

#[inline(never)]
fn survival_test() {
    let mut buf = [0u64; DEEP_SLOTS];
    let p = buf.as_mut_ptr();
    println!("\n[2] {DEPTH} nested calls, then ordinary work (entries still present)");

    macro_rules! step {
        ($name:expr, $work:expr) => {{
            black_box(deep(black_box(DEPTH)));
            $work;
            snapshot!(p, DEEP_SLOTS);
            let ret = unsafe { DEEP_RET };
            let left = unsafe { std::slice::from_raw_parts(p, DEEP_SLOTS) }.iter().filter(|&&v| v == ret).count();
            println!("  {:<28}{left:>4}", $name);
        }};
    }
    step!("nothing", ());
    step!("Sleep(1 ms)", unsafe { Sleep(1) });
    step!("Sleep(5 s)", unsafe { Sleep(5000) });
    step!("println!", println!("  (printing)"));
    step!("read a file", drop(black_box(std::fs::read("C:/Windows/win.ini"))));
    step!("spawn and join a thread", std::thread::spawn(|| black_box(1)).join().unwrap());
}

/// Tries to wipe a leftover entry. The last attempt is expected to crash the process.
#[inline(never)]
fn write_test() {
    black_box(deep(black_box(DEPTH)));
    let target = ssp!() - 8 * (DEPTH as usize - 10);
    let read = || unsafe { (target as *const u64).read_volatile() };
    let zero = 0u64;
    println!("\n[3] wiping the leftover at {target:#x} (now {:#x})", read());
    unsafe {
        let ok = WriteProcessMemory(GetCurrentProcess(), target, &zero, 8, &mut 0);
        println!("  WriteProcessMemory: ok={ok} error={} value={:#x}", GetLastError(), read());
        let ok = VirtualProtect(target, 8, 0x04, &mut 0);
        println!("  VirtualProtect RW:  ok={ok} error={} value={:#x}", GetLastError(), read());
        println!("  direct write...");
        (target as *mut u64).write_volatile(0);
    }
    println!("  direct write: succeeded, value={:#x}", read());
}

fn main() {
    let mut flags = 0u32;
    unsafe { GetProcessMitigationPolicy(GetCurrentProcess(), 15, &mut flags, 4) };
    let p = ssp!();
    println!("shadow stack policy flags: {flags:#x}, SSP: {p:#x}");
    if p == 0 {
        println!("no user shadow stack in this process");
        std::process::exit(2);
    }
    let m = region(p);
    println!("region: base {:#x}, size {:#x}, state {:#x}, protect {:#x}, type {:#x}",
        m.base, m.region_size, m.state, m.protect, m.kind);
    if p - m.base < 8 * (DEEP_SLOTS + 64) {
        println!("not enough committed shadow stack below SSP");
        std::process::exit(3);
    }
    if std::env::args().any(|a| a == "--write") {
        write_test();
    } else if std::env::args().any(|a| a == "--vanish") {
        vanished::main();
    } else if std::env::args().any(|a| a == "--compare") {
        compare::main();
    } else if std::env::args().any(|a| a == "--idle") {
        println!("idle victim pid {}", std::process::id());
        use std::io::Write as _; std::io::stdout().flush().ok();
        loop { unsafe { Sleep(0x0FFFFFFF) } }
    } else if let Some(a) = std::env::args().find(|a| a.starts_with("--target")) {
        vanished::target(a != "--target-clean");
    } else {
        chain_test();
        survival_test();
    }
}
