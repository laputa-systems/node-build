//! Experimental RSA generation reservation accounting.
//!
//! The quantity tracked here is a conservative charge for shim-owned requested
//! allocations, not resident memory. External inputs, caller buffers, allocator
//! overhead, other algorithms, and changes in host pressure remain outside it.
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub(crate) struct Ledger {
    charged: AtomicU64,
}

pub(crate) struct Reservation<'a> {
    ledger: &'a Ledger,
    amount: u64,
}

impl Ledger {
    pub(crate) const fn new() -> Self {
        Self { charged: AtomicU64::new(0) }
    }

    /// Reserve before allocation. A failed pressure probe must be represented
    /// by None; it never means unlimited memory. All arithmetic is checked.
    pub(crate) fn try_reserve(&self, amount: u64, available: Option<u64>) -> Option<Reservation<'_>> {
        let available = available?;
        if amount == 0 || available == 0 { return None; }
        self.charged.fetch_update(Ordering::AcqRel, Ordering::Acquire, |total| {
            let next = total.checked_add(amount)?;
            (next <= available).then_some(next)
        }).ok()?;
        Some(Reservation { ledger: self, amount })
    }
}

impl<'a> Reservation<'a> {
    pub(crate) fn amount(&self) -> u64 { self.amount }

    /// Move part of an existing charge to another owner without changing the
    /// global total. Both tokens release their own portion when destroyed.
    pub(crate) fn split(&mut self, amount: u64) -> Option<Reservation<'a>> {
        if amount == 0 || amount > self.amount { return None; }
        self.amount -= amount;
        Some(Reservation { ledger: self.ledger, amount })
    }

    /// Transfer the surviving allocation charge to the key and release the
    /// generation-only portion after every temporary has been destroyed.
    pub(crate) fn retain(&mut self, amount: u64) -> bool {
        if amount > self.amount { return false; }
        self.ledger.charged.fetch_sub(self.amount - amount, Ordering::AcqRel);
        self.amount = amount;
        true
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.ledger.charged.fetch_sub(self.amount, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn fails_closed_and_checks_overflow() {
        let ledger = Ledger::default();
        assert!(ledger.try_reserve(1, None).is_none());
        assert!(ledger.try_reserve(1, Some(0)).is_none());
        assert!(ledger.try_reserve(0, Some(1)).is_none());
        let charge = ledger.try_reserve(u64::MAX, Some(u64::MAX)).unwrap();
        assert!(ledger.try_reserve(1, Some(u64::MAX)).is_none());
        drop(charge);
        assert!(ledger.try_reserve(1, Some(1)).is_some());
    }

    #[test]
    fn retains_key_charge_until_drop() {
        let ledger = Ledger::default();
        let mut key = ledger.try_reserve(90, Some(100)).unwrap();
        assert!(!key.retain(91));
        assert!(ledger.try_reserve(11, Some(100)).is_none());
        assert!(key.retain(20));
        let second = ledger.try_reserve(80, Some(100)).unwrap();
        assert!(ledger.try_reserve(1, Some(100)).is_none());
        drop(key);
        assert!(ledger.try_reserve(20, Some(100)).is_some());
        drop(second);
        assert!(ledger.try_reserve(100, Some(100)).is_some());
    }

    #[test]
    fn split_transfers_ownership_without_releasing_pressure() {
        let ledger = Ledger::default();
        let mut private = ledger.try_reserve(100, Some(100)).unwrap();
        assert!(private.split(101).is_none());
        let public = private.split(25).unwrap();
        assert!(ledger.try_reserve(1, Some(100)).is_none());
        drop(private);
        assert!(ledger.try_reserve(76, Some(100)).is_none());
        let spare = ledger.try_reserve(75, Some(100)).unwrap();
        drop(public);
        drop(spare);
        assert!(ledger.try_reserve(100, Some(100)).is_some());
    }

    #[test]
    fn simultaneous_reservations_share_one_ledger() {
        let ledger = Arc::new(Ledger::default());
        let enter = Arc::new(Barrier::new(3));
        let leave = Arc::new(Barrier::new(3));
        let threads: Vec<_> = (0..2).map(|_| {
            let (ledger, enter, leave) = (ledger.clone(), enter.clone(), leave.clone());
            std::thread::spawn(move || {
                enter.wait();
                let token = ledger.try_reserve(60, Some(100));
                leave.wait();
                token.is_some()
            })
        }).collect();
        enter.wait();
        leave.wait();
        assert_eq!(threads.into_iter().map(|t| t.join().unwrap()).filter(|ok| *ok).count(), 1);
    }
}
