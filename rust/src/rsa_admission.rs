//! Experimental RSA generation reservation accounting.
//!
//! The quantity tracked here is a conservative charge for shim-owned requested
//! allocations, not resident memory. External inputs, caller buffers, allocator
//! overhead, other algorithms, and changes in host pressure remain outside it.
use std::sync::Mutex;

#[derive(Default)]
pub(crate) struct Ledger {
    charged: Mutex<u64>,
}

pub(crate) struct Reservation<'a> {
    ledger: &'a Ledger,
    amount: u64,
}

impl Ledger {
    /// Reserve before allocation. A failed pressure probe must be represented
    /// by None; it never means unlimited memory. All arithmetic is checked.
    pub(crate) fn try_reserve(&self, amount: u64, available: Option<u64>) -> Option<Reservation<'_>> {
        let available = available?;
        if amount == 0 || available == 0 { return None; }
        let mut total = self.charged.lock().ok()?;
        let next = total.checked_add(amount)?;
        if next > available { return None; }
        *total = next;
        Some(Reservation { ledger: self, amount })
    }
}

impl Reservation<'_> {
    /// Transfer the surviving allocation charge to the key and release the
    /// generation-only portion after every temporary has been destroyed.
    pub(crate) fn retain(&mut self, amount: u64) -> bool {
        if amount > self.amount { return false; }
        let mut total = match self.ledger.charged.lock() {
            Ok(total) => total,
            Err(poisoned) => poisoned.into_inner(),
        };
        *total -= self.amount - amount;
        self.amount = amount;
        true
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut total = match self.ledger.charged.lock() {
            Ok(total) => total,
            Err(poisoned) => poisoned.into_inner(),
        };
        *total -= self.amount;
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
