//! Fallible ownership for RSA handles created on the generation path.
use std::alloc::{self, Layout};

pub(crate) fn try_box<T>(value: T) -> Option<Box<T>> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 { return Some(Box::new(value)); }
    // SAFETY: layout is nonzero and valid for T. On success the allocation
    // is aligned and exclusively owned, and the write initializes exactly T.
    let ptr = unsafe { alloc::alloc(layout).cast::<T>() };
    if ptr.is_null() { return None; }
    unsafe { ptr.write(value); }
    // SAFETY: ptr now owns one initialized T from the global allocator with
    // the same layout Box uses; ownership is transferred exactly once.
    Some(unsafe { Box::from_raw(ptr) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Tracked<'a>(&'a AtomicUsize);
    impl Drop for Tracked<'_> {
        fn drop(&mut self) { self.0.fetch_add(1, Ordering::SeqCst); }
    }
    #[test]
    fn transfers_and_releases_ownership() {
        let drops = AtomicUsize::new(0);
        let value = try_box(Tracked(&drops)).unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(value);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(*try_box(()).unwrap(), ());
    }
}
