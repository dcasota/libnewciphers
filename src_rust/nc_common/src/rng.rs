//! `randombytes`: the system RNG, with a thread-local override used by the known-answer tests.

use crate::drbg::NistCtrDrbg;
use crate::NcError;
use std::cell::RefCell;

/// The type of a `randombytes` override: a closure that fills the whole buffer.
pub type RandombytesHook = Box<dyn FnMut(&mut [u8]) + Send>;

thread_local! {
    static HOOK: RefCell<Option<RandombytesHook>> = const { RefCell::new(None) };
}

/// Fills `buf` with cryptographically secure random bytes.
///
/// Uses the operating-system RNG (through the `getrandom` crate) unless a hook has been
/// installed on the current thread with [`set_randombytes_hook`], in which case the hook
/// produces the bytes. Returns [`NcError::Rng`] if the system RNG fails.
///
/// The hook must not call `randombytes` or `set_randombytes_hook` itself (that panics).
pub fn randombytes(buf: &mut [u8]) -> Result<(), NcError> {
    let hooked = HOOK.with(|h| match h.borrow_mut().as_mut() {
        Some(f) => {
            f(buf);
            true
        }
        None => false,
    });
    if hooked {
        return Ok(());
    }
    getrandom::fill(buf).map_err(|_| NcError::Rng)
}

/// Installs (`Some`) or removes (`None`) the `randombytes` override of the **current thread**.
///
/// Unlike the C library, where the hook is one global function pointer, the hook is
/// thread-local: the Rust test harness runs tests on several threads, and each test can install
/// its own deterministic generator without disturbing the others. Remove the hook with `None`
/// to return to the system RNG.
pub fn set_randombytes_hook(hook: Option<RandombytesHook>) {
    HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Convenience for known-answer tests: makes `randombytes` on the current thread return the
/// output of a [`NistCtrDrbg`] seeded with `seed`, exactly like `randombytes_init(seed, NULL,
/// 256)` in the NIST KAT tooling. Equivalent to installing a hook that owns the DRBG.
pub fn set_randombytes_nist_drbg(seed: &[u8; 48]) {
    let mut drbg = NistCtrDrbg::new(seed);
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| drbg.fill(buf))));
}
