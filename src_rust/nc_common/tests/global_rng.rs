//! The process-wide random number generator (`set_global_randombytes`).
//!
//! This lives in its own test binary, with a single test function, because the generator is
//! shared by all threads of the process: it must not disturb the tests of `vectors.rs`.

use nc_common::{
    randombytes, set_global_randombytes, set_randombytes_hook, GlobalRandombytes, NcError,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[test]
fn global_randombytes() {
    // nothing installed: the system RNG
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    randombytes(&mut a).unwrap();
    randombytes(&mut b).unwrap();
    assert_ne!(a, b);
    assert!(set_global_randombytes(None).is_none());

    // installed: used by this thread and by every other thread
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let rng: GlobalRandombytes = Arc::new(move |buf: &mut [u8]| {
        counter.fetch_add(1, Ordering::SeqCst);
        buf.fill(0x5A);
        Ok(())
    });
    assert!(set_global_randombytes(Some(rng)).is_none());
    randombytes(&mut a).unwrap();
    assert_eq!(a, [0x5A; 32]);
    let threads: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..1000 {
                    let mut x = [0u8; 16];
                    randombytes(&mut x).unwrap();
                    assert_eq!(x, [0x5A; 16]);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1 + 8 * 1000);

    // a thread-local hook has priority over the process-wide generator
    set_randombytes_hook(Some(Box::new(|buf: &mut [u8]| buf.fill(0x11))));
    randombytes(&mut a).unwrap();
    assert_eq!(a, [0x11; 32]);
    set_randombytes_hook(None);
    randombytes(&mut a).unwrap();
    assert_eq!(a, [0x5A; 32]);

    // a failing generator makes randombytes fail; there is no fallback to the system RNG
    let failing: GlobalRandombytes = Arc::new(|_buf: &mut [u8]| Err(NcError::Rng));
    assert!(set_global_randombytes(Some(failing)).is_some());
    a = [0xEE; 32];
    assert_eq!(randombytes(&mut a), Err(NcError::Rng));
    assert_eq!(a, [0xEE; 32]);
    let from_thread = std::thread::spawn(|| randombytes(&mut [0u8; 8]))
        .join()
        .unwrap();
    assert_eq!(from_thread, Err(NcError::Rng));

    // replacing the generator while other threads draw from it is safe
    let stop = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while stop.load(Ordering::SeqCst) == 0 {
                    let mut x = [0u8; 8];
                    match randombytes(&mut x) {
                        Ok(()) => assert!(x == [0xA1; 8] || x == [0xB2; 8]),
                        Err(e) => assert_eq!(e, NcError::Rng),
                    }
                }
            })
        })
        .collect();
    for i in 0..2000 {
        let v = if i % 2 == 0 { 0xA1 } else { 0xB2 };
        set_global_randombytes(Some(Arc::new(move |buf: &mut [u8]| {
            buf.fill(v);
            Ok(())
        })));
    }
    stop.store(1, Ordering::SeqCst);
    for w in workers {
        w.join().unwrap();
    }

    // removed: the system RNG again
    assert!(set_global_randombytes(None).is_some());
    randombytes(&mut a).unwrap();
    randombytes(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0x5A; 32]);
}
