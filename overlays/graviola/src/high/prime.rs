// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
//! Public-input probabilistic primality testing.

use crate::low;

/// Failures of a probabilistic primality check.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimeCheckError {
    /// The caller requested cancellation.
    Cancelled,
    /// Scratch allocation failed or the input length cannot be represented.
    Allocation,
    /// The operating system random source failed.
    Entropy,
}

impl core::fmt::Display for PrimeCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "prime check cancelled",
            Self::Allocation => "prime check allocation failed",
            Self::Entropy => "prime check entropy unavailable",
        })
    }
}

impl core::error::Error for PrimeCheckError {}

fn words(count: usize) -> Result<Vec<u64>, PrimeCheckError> {
    let mut result = Vec::new();
    result.try_reserve_exact(count).map_err(|_| PrimeCheckError::Allocation)?;
    result.resize(count, 0);
    Ok(result)
}

fn bytes(count: usize) -> Result<Vec<u8>, PrimeCheckError> {
    let mut result = Vec::new();
    result.try_reserve_exact(count).map_err(|_| PrimeCheckError::Allocation)?;
    result.resize(count, 0);
    Ok(result)
}

/// Test an unsigned big-endian integer using randomized Miller–Rabin rounds.
///
/// At least 64 rounds are used for inputs up to 2048 bits and 128 otherwise.
/// `checks` is rounded up to a multiple of that minimum. The callback is
/// checked after trial division and after each successful round; returning
/// false cancels the operation. Input bytes are public.
///
/// # Errors
/// Returns an error if allocation or operating-system entropy fails, or if
/// the callback requests cancellation.
pub fn check(candidate: &[u8], checks: u32, mut keep_running: impl FnMut() -> bool) -> Result<bool, PrimeCheckError> {
    check_with(candidate, checks, &mut keep_running, &mut |out| {
        getrandom::fill(out).map_err(|_| PrimeCheckError::Entropy)
    })
}

fn check_with(candidate: &[u8], checks: u32, keep_running: &mut dyn FnMut() -> bool,
              fill: &mut dyn FnMut(&mut [u8]) -> Result<(), PrimeCheckError>) -> Result<bool, PrimeCheckError> {
    let candidate = &candidate[candidate.iter().position(|b| *b != 0).unwrap_or(candidate.len())..];
    if candidate.is_empty() { return Ok(false); }
    if candidate.len() == 1 && candidate[0] <= 3 { return Ok(candidate[0] >= 2); }
    if candidate[candidate.len() - 1] & 1 == 0 { return Ok(false); }
    // Small factors are rejected before the expensive modular operations.
    const SMALL: [u32; 24] = [3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,97];
    for prime in SMALL {
        let mut remainder = 0u32;
        for &byte in candidate { remainder = (remainder * 256 + u32::from(byte)) % prime; }
        if remainder == 0 { return Ok(candidate.len() == 1 && u32::from(candidate[0]) == prime); }
    }
    if !keep_running() { return Err(PrimeCheckError::Cancelled); }
    let bits = candidate.len().checked_mul(8).and_then(|n| n.checked_sub(candidate[0].leading_zeros() as usize)).ok_or(PrimeCheckError::Allocation)?;
    let count = candidate.len().checked_add(7).ok_or(PrimeCheckError::Allocation)? / 8;
    let mut modulus = words(count)?;
    for (i, &byte) in candidate.iter().rev().enumerate() { modulus[i / 8] |= u64::from(byte) << ((i % 8) * 8); }
    let mut one = words(count)?; one[0] = 1;
    let mut minus_one = words(count)?;
    low::bignum_optsub(&mut minus_one, &modulus, &one, 1);
    let twos = low::bignum_ctz(&minus_one);
    let mut odd = words(count)?;
    low::bignum_shr_small(&mut odd, &minus_one[twos / 64..], (twos % 64) as u8);
    let mut montifier = words(count)?;
    let mut scratch = words(count)?;
    low::bignum_montifier(&mut montifier, &modulus, &mut scratch);
    let mut one_mont = words(count)?;
    low::bignum_montmul(&mut one_mont, &one, &montifier, &modulus);
    let mut base = words(count)?;
    let mut base_mont = words(count)?;
    let mut accumulator = words(count)?;
    let mut next = words(count)?;
    let mut z = words(count)?;
    let mut random = bytes(candidate.len())?;
    let minimum = if bits > 2048 { 128u64 } else { 64u64 };
    let rounds = u64::from(checks).max(1).div_ceil(minimum) * minimum;
    for _ in 0..rounds {
        loop {
            fill(&mut random)?;
            random[0] &= 0xff >> candidate[0].leading_zeros();
            base.fill(0);
            for (i, &byte) in random.iter().rev().enumerate() { base[i / 8] |= u64::from(byte) << ((i % 8) * 8); }
            if low::bignum_cmp_lt(&one, &base) != 0 && low::bignum_cmp_lt(&base, &minus_one) != 0 { break; }
            if !keep_running() { return Err(PrimeCheckError::Cancelled); }
        }
        low::bignum_montmul(&mut base_mont, &base, &montifier, &modulus);
        accumulator.copy_from_slice(&one_mont);
        for &word in odd.iter().rev() {
            for bit in (0..64).rev() {
                low::bignum_montmul(&mut next, &accumulator, &accumulator, &modulus);
                core::mem::swap(&mut next, &mut accumulator);
                if (word >> bit) & 1 != 0 {
                    low::bignum_montmul(&mut next, &accumulator, &base_mont, &modulus);
                    core::mem::swap(&mut next, &mut accumulator);
                }
            }
        }
        low::bignum_demont(&mut z, &accumulator, &modulus);
        if !low::bignum_eq(&z, &one) && !low::bignum_eq(&z, &minus_one) {
            let mut passed = false;
            for _ in 1..twos {
                low::bignum_montmul(&mut next, &accumulator, &accumulator, &modulus);
                core::mem::swap(&mut next, &mut accumulator);
                low::bignum_demont(&mut z, &accumulator, &modulus);
                if low::bignum_eq(&z, &minus_one) { passed = true; break; }
                if low::bignum_eq(&z, &one) { return Ok(false); }
            }
            if !passed { return Ok(false); }
        }
        if !keep_running() { return Err(PrimeCheckError::Cancelled); }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_and_carmichael_numbers() {
        for (n, expected) in [(0u64,false),(1,false),(2,true),(3,true),(4,false),(97,true),
                              (101,true),(561,false),(1105,false),(1729,false),(3215031751,false)] {
            assert_eq!(check(&n.to_be_bytes(), 0, || true), Ok(expected), "{n}");
        }
        assert_eq!(check(&[0,0,101], 0, || true), Ok(true));
    }

    #[test]
    fn minimum_rounds_and_cancellation() {
        let mut fills = 0;
        let mut fill = |out: &mut [u8]| { fills += 1; out.fill(0); *out.last_mut().unwrap() = 2; Ok(()) };
        let mut calls = 0;
        let mut running = || { calls += 1; true };
        assert_eq!(check_with(&[101], 65, &mut running, &mut fill), Ok(true));
        assert_eq!(fills, 128);
        assert_eq!(calls, 129);
        let mut rounds = 0;
        let mut after_one_round = || { rounds += 1; rounds < 2 };
        let mut one_fill = |out: &mut [u8]| { out.fill(0); *out.last_mut().unwrap() = 2; Ok(()) };
        assert_eq!(check_with(&[101], 1000, &mut after_one_round, &mut one_fill), Err(PrimeCheckError::Cancelled));
        assert_eq!(rounds, 2);
        let mut stop = || false;
        let mut unused = |_out: &mut [u8]| panic!("entropy after cancellation");
        assert_eq!(check_with(&[101], 0, &mut stop, &mut unused), Err(PrimeCheckError::Cancelled));
    }

    #[test]
    fn known_multiword_prime() {
        // 2^521 - 1 is a Mersenne prime.
        let mut n = [0xff; 66];
        n[0] = 1;
        assert_eq!(check(&n, 0, || true), Ok(true));
        n[65] = 0xfd;
        assert_eq!(check(&n, 0, || true), Ok(false));
    }

    #[test]
    fn large_prime_uses_128_rounds() {
        // 2^2203 - 1 is a Mersenne prime.
        let mut n = [0xff; 276];
        n[0] = 7;
        let mut fills = 0;
        let mut fill = |out: &mut [u8]| { fills += 1; out.fill(0); *out.last_mut().unwrap() = 2; Ok(()) };
        assert_eq!(check_with(&n, 0, &mut || true, &mut fill), Ok(true));
        assert_eq!(fills, 128);
    }

    #[test]
    fn oversized_allocation_fails_without_panicking() {
        assert!(matches!(words(usize::MAX), Err(PrimeCheckError::Allocation)));
        assert!(matches!(bytes(usize::MAX), Err(PrimeCheckError::Allocation)));
    }

    #[test]
    fn entropy_failure_is_returned() {
        let mut fill = |_out: &mut [u8]| Err(PrimeCheckError::Entropy);
        assert_eq!(check_with(&[101], 0, &mut || true, &mut fill), Err(PrimeCheckError::Entropy));
    }
}
