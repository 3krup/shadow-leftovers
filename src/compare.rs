//! Which stack keeps the address of freed code longer when nobody wipes anything?

use super::vanished::{callee, vanished, Stub, VirtualAlloc, VirtualFree, MEM_FREE};
use super::*;

/// How far below the stack pointer the normal stack is cleaned and read.
const WINDOW: usize = 40 * 1024;

/// Same routine as the stub in vanished.rs, but with a chosen frame size.
fn load_stub(frame: u32) -> usize {
    assert!(frame % 16 == 8, "frame must keep the stack aligned");
    let mut code = vec![0x48, 0x81, 0xEC]; //                 00 sub  rsp, frame
    code.extend(frame.to_le_bytes());
    code.extend([0x85, 0xC9]); //                             07 test ecx, ecx
    code.extend([0x74, 0x09]); //                             09 jz   14h
    code.extend([0xFF, 0xC9]); //                             0B dec  ecx
    code.extend([0xE8, 0xEE, 0xFF, 0xFF, 0xFF]); //           0D call 00h
    code.extend([0xEB, 0x02]); //                             12 jmp  16h
    code.extend([0xFF, 0xD2]); //                             14 call rdx
    code.extend([0x48, 0x81, 0xC4]); //                       16 add  rsp, frame
    code.extend(frame.to_le_bytes());
    code.push(0xC3); //                                       1D ret
    unsafe {
        let p = VirtualAlloc(0, 4096, 0x3000, 0x04);
        assert!(p != 0, "VirtualAlloc failed");
        std::ptr::copy_nonoverlapping(code.as_ptr(), p as *mut u8, code.len());
        assert!(VirtualProtect(p, 4096, 0x20, &mut 0) != 0, "VirtualProtect failed");
        p
    }
}

struct Counts {
    normal: usize,
    shadow: usize,
    normal_noise: usize,
    shadow_noise: usize,
}

#[inline(never)]
fn run(depth: u32, frame: u32, execute: bool, work: fn()) -> Counts {
    let mut shadow = [0u64; DEEP_SLOTS];
    let mut normal = vec![0u64; WINDOW / 8];
    let (shadow_out, normal_out) = (shadow.as_mut_ptr(), normal.as_mut_ptr());
    let stub = load_stub(frame);
    let code: Stub = unsafe { std::mem::transmute(stub) };
    let rsp: usize;
    unsafe { asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack)) };
    let low = rsp - WINDOW;

    // Push old entries out of the shadow stack, then commit and clean the normal one.
    black_box(deep(black_box(DEPTH)));
    let mut page = rsp;
    while page > low {
        page -= 4096;
        unsafe { (page as *const u8).read_volatile() };
    }
    unsafe {
        asm!("rep stosb", inout("rcx") WINDOW => _, inout("rdi") low => _, in("al") 0u8, options(nostack))
    };

    if execute {
        code(depth - 1, callee);
    }
    let freed = unsafe { VirtualFree(stub, 0, 0x8000) };
    work();

    snapshot!(shadow_out, DEEP_SLOTS);
    unsafe {
        asm!("rep movsq", inout("rcx") WINDOW / 8 => _, inout("rsi") low => _, inout("rdi") normal_out => _, options(nostack))
    };

    assert!(freed != 0 && region(stub).state == MEM_FREE, "stub memory is still mapped");
    let split = |entries: &[u64]| {
        let hits = vanished(entries);
        let ours = hits.iter().filter(|&&v| v == stub as u64 + 0x12 || v == stub as u64 + 0x16).count();
        (ours, hits.len() - ours)
    };
    let ((normal, normal_noise), (shadow, shadow_noise)) = (split(&normal), split(&shadow));
    Counts { normal, shadow, normal_noise, shadow_noise }
}

fn read_file() {
    drop(black_box(std::fs::read("C:/Windows/win.ini")));
}

fn thread() {
    std::thread::spawn(|| black_box(1)).join().unwrap();
}

fn sort_and_format() {
    let mut v: Vec<u64> = (0..5000u64).map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15)).collect();
    v.sort();
    black_box(format!("{:?}", &v[..50]));
}

fn mixed() {
    for _ in 0..20 {
        read_file();
        thread();
        sort_and_format();
        unsafe { Sleep(1) };
    }
}

pub fn main() {
    let works: [(&str, fn()); 6] = [
        ("free only", || ()),
        ("sleep 100 ms", || unsafe { Sleep(100) }),
        ("read a file", read_file),
        ("run a thread", thread),
        ("sort + format", sort_and_format),
        ("mix x20", mixed),
    ];
    println!("\n[6] freed code, nothing wiped: entries left as normal / shadow");
    print!("{:<8}{:<8}", "frame", "calls");
    works.iter().for_each(|w| print!("{:>15}", w.0));
    println!();
    let (mut normal_moved, mut shadow_moved, mut normal_noise, mut shadow_noise) = (0, 0, 0, 0);
    for frame in [0x28, 0x88, 0x208] {
        for depth in [2, 4, 8, 16, 32] {
            print!("{:<8}{:<8}", frame, depth);
            for (_, work) in works {
                let c = run(depth, frame, true, work);
                let again = run(depth, frame, true, work);
                normal_moved += (again.normal != c.normal) as usize;
                shadow_moved += (again.shadow != c.shadow) as usize;
                normal_noise += c.normal_noise + again.normal_noise;
                shadow_noise += c.shadow_noise + again.shadow_noise;
                print!("{:>15}", format!("{} / {}", c.normal, c.shadow));
            }
            println!();
        }
    }
    println!("cells that changed when repeated, out of 90: normal {normal_moved}, shadow {shadow_moved}");
    println!("wrong hits over 180 runs: normal {normal_noise}, shadow {shadow_noise}");

    println!("\n[7] stub loaded and freed but never run: wrong hits as normal / shadow");
    print!("{:<16}", "");
    works.iter().for_each(|(_, work)| {
        let c = run(1, 0x28, false, *work);
        print!("{:>15}", format!("{} / {}", c.normal + c.normal_noise, c.shadow + c.shadow_noise));
    });
    println!();
}
