//! Does code that ran from freed memory leave its address on the shadow stack?

use super::*;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::channel;

#[link(name = "kernel32")]
extern "system" {
    pub fn VirtualAlloc(addr: usize, len: usize, kind: u32, protect: u32) -> usize;
    pub fn VirtualFree(addr: usize, len: usize, kind: u32) -> i32;
}

const MEM_COMMIT: u32 = 0x1000;
pub const MEM_FREE: u32 = 0x10000;

/// stub(n, callee): calls itself n times, then calls `callee` once and returns.
const STUB: [u8; 24] = [
    0x48, 0x83, 0xEC, 0x28, // 00 sub  rsp, 28h
    0x85, 0xC9, //             04 test ecx, ecx
    0x74, 0x09, //             06 jz   11h
    0xFF, 0xC9, //             08 dec  ecx
    0xE8, 0xF1, 0xFF, 0xFF, 0xFF, // 0A call 00h
    0xEB, 0x02, //             0F jmp  13h
    0xFF, 0xD2, //             11 call rdx
    0x48, 0x83, 0xC4, 0x28, // 13 add  rsp, 28h
    0xC3, //                   17 ret
];

pub type Stub = extern "system" fn(u32, extern "system" fn());

static CALLS: AtomicU64 = AtomicU64::new(0);

pub extern "system" fn callee() {
    CALLS.fetch_add(1, Ordering::Relaxed);
}

fn load_stub() -> usize {
    unsafe {
        let p = VirtualAlloc(0, 4096, 0x3000, 0x04);
        assert!(p != 0, "VirtualAlloc failed");
        std::ptr::copy_nonoverlapping(STUB.as_ptr(), p as *mut u8, STUB.len());
        assert!(VirtualProtect(p, 4096, 0x20, &mut 0) != 0, "VirtualProtect failed");
        p
    }
}

/// Entries whose target is a user address with no memory behind it. Doesn't know the stub address.
pub fn vanished(entries: &[u64]) -> Vec<u64> {
    entries
        .iter()
        .copied()
        .filter(|&v| v > 0xFFFF && v < 0x7FFF_FFFF_0000 && region(v as usize).state == MEM_FREE)
        .collect()
}

fn in_stub(v: u64, stub: usize) -> bool {
    v > stub as u64 && v < (stub + STUB.len()) as u64
}

/// Counts return addresses into the stub in a normal stack range. Inline, so it adds no calls.
macro_rules! count_on_stack {
    ($from:expr, $to:expr, $stub:expr) => {{
        let (mut p, mut n) = ($from, 0u32);
        while p < $to {
            let v = unsafe { (p as *const u64).read_volatile() };
            n += (v > $stub as u64 && v < $stub as u64 + 24) as u32;
            p += 8;
        }
        n
    }};
}

struct Outcome {
    blind: usize,
    correct: usize,
    stack_before_wipe: u32,
    stack_after_wipe: u32,
}

/// Runs the stub, frees it, wipes the unused normal stack, does `work`, then scans the leftovers.
#[inline(never)]
fn run(depth: u32, work: fn()) -> Outcome {
    let mut buf = [0u64; DEEP_SLOTS];
    let out = buf.as_mut_ptr();
    let stub = load_stub();
    let code: Stub = unsafe { std::mem::transmute(stub) };
    let rsp: usize;
    unsafe { asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack)) };
    let low = region(rsp).base;

    code(depth, callee);
    let freed = unsafe { VirtualFree(stub, 0, 0x8000) };

    let stack_before_wipe = count_on_stack!(low, rsp, stub);
    unsafe {
        asm!("rep stosb", inout("rcx") rsp - low => _, inout("rdi") low => _, in("al") 0u8, options(nostack))
    };
    let stack_after_wipe = count_on_stack!(low, rsp, stub);

    work();
    snapshot!(out, DEEP_SLOTS);

    assert!(freed != 0 && region(stub).state == MEM_FREE, "stub memory is still mapped");
    let hits = vanished(&buf);
    Outcome {
        blind: hits.len(),
        correct: hits.iter().filter(|&&v| in_stub(v, stub)).count(),
        stack_before_wipe,
        stack_after_wipe,
    }
}

#[inline(never)]
fn baseline() -> usize {
    let mut buf = [0u64; DEEP_SLOTS];
    let out = buf.as_mut_ptr();
    snapshot!(out, DEEP_SLOTS);
    vanished(&buf).len()
}

fn same_thread() {
    let works: [(&str, fn()); 4] = [
        ("free only", || ()),
        ("+ sleep 100 ms", || unsafe { Sleep(100) }),
        ("+ read a file", || drop(black_box(std::fs::read("C:/Windows/win.ini")))),
        ("+ 64 nested calls", || { black_box(deep(black_box(64))); }),
    ];
    println!("\n[4] stub runs, is freed, and the unused normal stack is wiped");
    println!("blind scan before the test: {} vanished entries", baseline());
    print!("{:<14}", "stub calls");
    works.iter().for_each(|w| print!("{:>19}", w.0));
    println!("{:>24}", "normal stack");
    let mut wrong = 0;
    for depth in [0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32] {
        print!("{:<14}", depth + 1);
        let mut stack = (0, 0);
        for (_, work) in works {
            let o = run(depth, work);
            wrong += o.blind - o.correct;
            stack = (o.stack_before_wipe, o.stack_after_wipe);
            print!("{:>19}", o.correct);
        }
        println!("{:>24}", format!("{} -> {} after wipe", stack.0, stack.1));
    }
    println!("hits that were not the stub: {wrong}");
}

static THREAD_SSP: AtomicUsize = AtomicUsize::new(0);

fn other_thread() {
    println!("\n[5] same thing in another thread, read from outside that thread");
    let (ready_tx, ready_rx) = channel();
    let (exit_tx, exit_rx) = channel::<()>();
    let stub = load_stub();
    let t = std::thread::spawn(move || {
        THREAD_SSP.store(ssp!(), Ordering::SeqCst);
        let code: Stub = unsafe { std::mem::transmute(stub) };
        code(31, callee);
        unsafe { VirtualFree(stub, 0, 0x8000) };
        ready_tx.send(()).unwrap();
        let _ = exit_rx.recv();
    });
    ready_rx.recv().unwrap();
    unsafe { Sleep(200) };

    let top = THREAD_SSP.load(Ordering::SeqCst);
    let m = region(top);
    let entries: Vec<u64> = (m.base..top).step_by(8).map(|p| unsafe { (p as *const u64).read_volatile() }).collect();
    let hits = vanished(&entries);
    let correct = hits.iter().filter(|&&v| in_stub(v, stub)).count();
    println!("thread waiting: {} vanished entries out of 32, {} of them the stub", hits.len(), correct);

    exit_tx.send(()).unwrap();
    t.join().unwrap();
    let after = region(top);
    println!("thread exited:  shadow stack {}", match after.state {
        MEM_FREE => "freed",
        MEM_COMMIT => "still mapped",
        _ => "reserved only",
    });
}

pub fn main() {
    same_thread();
    other_thread();
    println!("stub calls that reached the callee: {}", CALLS.load(Ordering::Relaxed));
}

/// Waits as a target for shadow-scan. With `infected`, one thread has run the stub and freed it.
pub fn target(infected: bool) {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let stub = load_stub();
        if infected {
            let code: Stub = unsafe { std::mem::transmute(stub) };
            code(31, callee);
        }
        unsafe { VirtualFree(stub, 0, 0x8000) };
        tx.send(stub).unwrap();
        loop {
            std::thread::park();
        }
    });
    println!("pid {} stub {:#x}", std::process::id(), rx.recv().unwrap());
    let _ = std::io::stdin().read_line(&mut String::new());
}
