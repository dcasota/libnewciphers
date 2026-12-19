//! `randombytes`: the system RNG, with two ways to replace it.
//!
//! Every key generation, encapsulation and randomized signature of the port draws its randomness
//! through [`randombytes`]. The bytes come from the first of these sources that is installed:
//!
//! 1. the hook of the **current thread** ([`set_randombytes_hook`], [`set_randombytes_try_hook`],
//!    [`set_randombytes_nist_drbg`]): meant for known-answer tests, which run in parallel and
//!    each need their own deterministic generator;
//! 2. the **process-wide** generator ([`set_global_randombytes`]): meant for production code
//!    that has to use a hardware RNG or an approved DRBG instead of the operating system;
//! 3. the operating-system RNG (the `getrandom` crate).
//!
//! A failure of any source is returned to the caller as [`NcError::Rng`] and from there by the
//! scheme function; no source is ever replaced silently by another one.

use crate::drbg::NistCtrDrbg;
use crate::NcError;
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

/// The type of an infallible thread-local `randombytes` override: a closure that fills the
/// whole buffer.
pub type RandombytesHook = Box<dyn FnMut(&mut [u8]) + Send>;

/// The type of a fallible thread-local `randombytes` override: a closure that fills the whole
/// buffer or reports that it could not.
pub type RandombytesTryHook = Box<dyn FnMut(&mut [u8]) -> Result<(), NcError> + Send>;

/// The type of a process-wide random number generator: it is shared by all threads, so it must
/// be `Send + Sync` and callable through a shared reference (use a `Mutex` inside for a
/// stateful generator).
pub type GlobalRandombytes = Arc<dyn Fn(&mut [u8]) -> Result<(), NcError> + Send + Sync>;

thread_local! {
    static HOOK: RefCell<Option<RandombytesTryHook>> = const { RefCell::new(None) };
}

static GLOBAL: RwLock<Option<GlobalRandombytes>> = RwLock::new(None);
/// `true` while `GLOBAL` holds a generator: keeps the lock off the default path.
static GLOBAL_SET: AtomicBool = AtomicBool::new(false);

/// Fills `buf` with cryptographically secure random bytes.
///
/// The bytes come from the hook of the current thread if one is installed, else from the
/// process-wide generator if one is installed, else from the operating-system RNG (see the
/// [module documentation](self)). Returns [`NcError::Rng`] if the source in use fails; the
/// content of `buf` is then unspecified and must not be used.
///
/// A thread-local hook must not call `randombytes` itself: the nested call returns
/// [`NcError::Rng`].
pub fn randombytes(buf: &mut [u8]) -> Result<(), NcError> {
    // `try_with`: during thread teardown the slot is gone, which means "no hook".
    let hooked = HOOK.try_with(|h| match h.try_borrow_mut() {
        Ok(mut slot) => slot.as_mut().map(|f| f(buf)),
        // the hook of this thread is running and called back into randombytes
        Err(_) => Some(Err(NcError::Rng)),
    });
    if let Ok(Some(result)) = hooked {
        return result.map_err(|_| NcError::Rng);
    }
    if GLOBAL_SET.load(Ordering::Acquire) {
        // Clone the handle and release the lock before calling out, so that generators run
        // concurrently and a slow one never blocks `set_global_randombytes`.
        let global = GLOBAL.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(f) = global {
            return f(buf).map_err(|_| NcError::Rng);
        }
    }
    getrandom::fill(buf).map_err(|_| NcError::Rng)
}

/// Installs (`Some`) or removes (`None`) the infallible `randombytes` override of the
/// **current thread**.
///
/// Unlike the C library, where the hook is one global function pointer, this hook is
/// thread-local: the Rust test harness runs tests on several threads, and each test can install
/// its own deterministic generator without disturbing the others. Remove the hook with `None`
/// to return to the process-wide generator or the system RNG. For a generator that can fail use
/// [`set_randombytes_try_hook`]; for one that all threads share use [`set_global_randombytes`].
///
/// # Panics
/// Panics if called from inside a running hook of the same thread.
pub fn set_randombytes_hook(hook: Option<RandombytesHook>) {
    set_randombytes_try_hook(hook.map(|mut f| -> RandombytesTryHook {
        Box::new(move |buf: &mut [u8]| {
            f(buf);
            Ok(())
        })
    }));
}

/// Installs (`Some`) or removes (`None`) a fallible `randombytes` override of the **current
/// thread**. An `Err` of the closure is returned by [`randombytes`] as [`NcError::Rng`] and
/// makes the scheme operation that asked for randomness fail.
///
/// # Panics
/// Panics if called from inside a running hook of the same thread.
pub fn set_randombytes_try_hook(hook: Option<RandombytesTryHook>) {
    HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Installs (`Some`) or removes (`None`) the **process-wide** random number generator, used by
/// every thread that has no hook of its own. Returns the generator that was installed before.
///
/// This is the way to make the whole library draw from a hardware RNG or an approved DRBG:
///
/// ```
/// use std::sync::Arc;
/// use nc_common::{randombytes, set_global_randombytes, NcError};
///
/// set_global_randombytes(Some(Arc::new(|buf: &mut [u8]| {
///     // call the device here; report a failure as Err(NcError::Rng)
///     getrandom_from_device(buf).map_err(|_| NcError::Rng)
/// })));
/// let mut key = [0u8; 32];
/// randombytes(&mut key).unwrap();
/// set_global_randombytes(None); // back to the operating-system RNG
/// # fn getrandom_from_device(buf: &mut [u8]) -> Result<(), ()> { buf.fill(7); Ok(()) }
/// # assert_eq!(key, [7u8; 32]);
/// ```
///
/// The generator must be cryptographically secure: the library adds nothing to its output. It
/// is called concurrently from all threads. A call to [`randombytes`] that is already inside the
/// previous generator finishes with it.
pub fn set_global_randombytes(rng: Option<GlobalRandombytes>) -> Option<GlobalRandombytes> {
    let mut slot = GLOBAL.write().unwrap_or_else(|e| e.into_inner());
    GLOBAL_SET.store(rng.is_some(), Ordering::Release);
    std::mem::replace(&mut *slot, rng)
}

/// Convenience for known-answer tests: makes `randombytes` on the current thread return the
/// output of a [`NistCtrDrbg`] seeded with `seed`, exactly like `randombytes_init(seed, NULL,
/// 256)` in the NIST KAT tooling. Equivalent to installing a hook that owns the DRBG.
pub fn set_randombytes_nist_drbg(seed: &[u8; 48]) {
    let mut drbg = NistCtrDrbg::new(seed);
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| drbg.fill(buf))));
}
