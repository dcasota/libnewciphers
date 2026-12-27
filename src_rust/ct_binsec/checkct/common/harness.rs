//! What every BINSEC driver needs: the sources of secret and public values, the entry-point
//! descriptors cargo-checkct looks for, and an allocator that works without the C library.
//! Shared by all drivers of this workspace: each compiles it as its module `harness`
//! (`#[path = "../../common/harness.rs"]` in its main.rs).
//!
//! The RNG hooks and the descriptor layout follow the driver template of cargo-checkct
//! (<https://github.com/Ledger-Donjon/cargo-checkct>, commit
//! 07b8c87a650aaa132278ec3d78f5738177719233, `template/driver/src/rng.rs` and
//! `checkct_macros/src/lib.rs`; Copyright 2024 Ledger, MIT OR Apache-2.0). The descriptor is
//! made by `macro_rules!` instead of the template's procedural macro, so that the workspace
//! needs no crate from crates.io for it.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// One secret byte. cargo-checkct's BINSEC script replaces this function by a fresh secret
/// value on every call (`res := secret`); the body is never executed.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn __checkct_private_rand() -> u8 {
    unsafe { core::ptr::read_volatile(0xcafe as *const u8) }
}

/// One public byte: replaced by a fresh value that is the same in the two executions BINSEC
/// compares, but otherwise arbitrary (`res := nondet`).
#[unsafe(no_mangle)]
#[inline(never)]
pub fn __checkct_public_rand() -> u8 {
    unsafe { core::ptr::read_volatile(0xf00d as *const u8) }
}

/// BINSEC stops the analysis of a path that reaches this function. The probes cannot reach
/// it (the standard library's panic path does not end here); it is defined because
/// cargo-checkct warns about a driver without it.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn __checkct_panic() -> ! {
    #[allow(clippy::empty_loop)]
    loop {}
}

/// Secret values.
pub struct PrivateRng;
/// Public values.
pub struct PublicRng;

macro_rules! impl_rng {
    ($rng:ident, $rand:ident) => {
        // not every driver uses every method
        #[allow(dead_code)]
        impl $rng {
            #[inline(always)]
            pub fn next_u32(&mut self) -> u32 {
                u32::from_be_bytes([$rand(), $rand(), $rand(), $rand()])
            }

            #[inline(always)]
            pub fn fill_bytes(&mut self, dest: &mut [u8]) {
                for d in dest {
                    *d = $rand();
                }
            }

            pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
                let mut b = [0u8; N];
                self.fill_bytes(&mut b);
                b
            }
        }
    };
}

impl_rng!(PrivateRng, __checkct_private_rand);
impl_rng!(PublicRng, __checkct_public_rand);

/// The note that cargo-checkct finds by the symbol name `__checkct_entrypoint_descriptor__`
/// and that ends with the address of the entry point: an ELF note (name "checkct", type 1)
/// whose descriptor is a function pointer.
#[repr(C, packed(4))]
pub struct Descriptor {
    namesz: u32,
    descsz: u32,
    kind: u32,
    name: [u8; 8],
    entrypoint: fn(),
}

impl Descriptor {
    pub const fn new(entrypoint: fn()) -> Self {
        Self {
            namesz: 8,
            descsz: core::mem::size_of::<fn()>() as u32,
            kind: 1,
            name: *b"checkct\0",
            entrypoint,
        }
    }
}

/// `probe!(name, { body })` defines the entry point `fn name()` and its descriptor (in a
/// module of the same name, `name::__checkct_entrypoint_descriptor__`). Every entry point is
/// one BINSEC analysis.
macro_rules! probe {
    ($name:ident, $body:block) => {
        #[inline(never)]
        pub fn $name() {
            // The generated BINSEC script replaces both hooks; draw one public value so that
            // the public hook is part of every analysed path, as in the cargo-checkct examples.
            core::hint::black_box($crate::harness::PublicRng.next_u32());
            $body
        }

        #[allow(non_snake_case, non_upper_case_globals)]
        pub mod $name {
            #[used]
            #[unsafe(link_section = ".note.checkct")]
            pub static __checkct_entrypoint_descriptor__: $crate::harness::Descriptor =
                $crate::harness::Descriptor::new(super::$name);
        }
    };
}
pub(crate) use probe;

// ---- memory ----------------------------------------------------------------------------
//
// A bump allocator over a static arena. BINSEC starts at the probe, so the C library's
// malloc (which would need its own initialisation and system calls) must not be used. The
// arena's address and the allocation counter are constants of the file (TOP is in .data,
// not .bss, so BINSEC reads its initial value from the file), which makes every address a
// concrete number. Memory is never given back: each analysis starts from the file again.

const ARENA_BYTES: usize = 16 << 20;

#[repr(C, align(4096))]
struct Arena(UnsafeCell<[u8; ARENA_BYTES]>);

// SAFETY: the arena is only reached through the allocator, which hands out disjoint ranges.
unsafe impl Sync for Arena {}

static ARENA: Arena = Arena(UnsafeCell::new([0; ARENA_BYTES]));
static TOP: AtomicUsize = AtomicUsize::new(ARENA_BYTES);

pub struct Bump;

// SAFETY: every returned range lies inside the arena, is aligned as requested and is never
// handed out twice (TOP only decreases).
unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let top = TOP.load(Ordering::Relaxed);
        if layout.size() > top {
            return core::ptr::null_mut();
        }
        let start = (top - layout.size()) & !(layout.align() - 1);
        TOP.store(start, Ordering::Relaxed);
        // SAFETY: start + size <= ARENA_BYTES.
        unsafe { ARENA.0.get().cast::<u8>().add(start) }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GLOBAL: Bump = Bump;
