# shadow-leftovers

**Finding self-deleting code on Windows by reading the leftover return addresses on the CET shadow stack.**

📝 Blog post: [Finding Self-Deleting Code with Windows Shadow Stack Leftovers](https://ekrup.xyz/Blog/Shadow-Stack-Leftovers)

## What is this about

Some loaders run, map a payload, then free their own memory and disappear. By the time you acquire a dump there is nothing left to carve, and `malfind` has no region to look at.

On recent Intel and AMD CPUs the shadow stack keeps a second, write-protected copy of every return address. A `ret` moves the shadow stack pointer but leaves the old value in memory, so after code runs and frees itself its return addresses are still there, below the pointer, even when the normal stack has been wiped. A leftover return address into freed memory means code ran there and is now gone.

These four small Rust programs test that idea and turn it into a scanner.

## The tools

| Binary | What it does |
|---|---|
| `shadow-leftovers` | Runs the controlled experiments (do return addresses survive a return, a wipe, a free) and a harmless test victim |
| `shadow-scan` | Scans live processes and flags return addresses into freed memory, filtering out recently unloaded DLLs |
| `shadow-dump` | Does the same offline, from a process dump, plus a kernel-dump search |
| `shadow-inject` | A harmless self-deleting loader, for testing detection — it makes nested calls, jumps to a tiny resident stub, and the stub frees the loader region. No real payload runs. |

## Building

Needs a 64-bit MSVC toolchain. The binaries opt into the shadow stack with `/CETCOMPAT` (see `build.rs`); without it the process starts with no user shadow stack.

```powershell
cargo build --release
```

## Usage

```powershell
# Controlled experiments
shadow-leftovers                 # return addresses survive a return, and how long
shadow-leftovers --write         # try (and fail) to overwrite a leftover
shadow-leftovers --vanish        # freed code leaves its address behind
shadow-leftovers --compare       # shadow stack vs normal stack as evidence

# Scan live processes
shadow-scan --all                # every process with a shadow stack
shadow-scan -v <pid>...          # named processes, per-thread detail

# Work from a dump
shadow-dump write <pid> <file>   # write a process dump
shadow-dump read <file>...       # find leftovers in a dump
shadow-dump find <file> <hex>... # pages of a dump holding these values

# Harmless self-deleting loader, for testing detection
shadow-inject <pid>              # target must have a user shadow stack
```

## Notes and limits

This is research code, tested only in Windows Sandbox on one machine. A few things it does not do:

- it only flags memory the OS reports as completely free, not decommitted-but-reserved or reused ranges
- it does not suspend threads, so a running thread can give stale data
- a process without a shadow stack, or shallow code that makes only one or two calls, leaves nothing to find

See the [blog post](https://ekrup.xyz/Blog/Shadow-Stack-Leftovers) for the full method, measurements and caveats.

## Scope

For authorized security research and detection engineering. The injector is a harmless demonstrator that runs no real payload.
