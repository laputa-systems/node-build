use crate::{gshim_scrypt_check, gshim_scrypt_validate, scrypt_params};

#[test]
fn validation_distinguishes_invalid_and_limits() {
    for (n, r, p, maxmem, expected) in [
        (1, 1, 1, 0, 0), (3, 1, 1, 0, 0), (16, 0, 1, 0, 0),
        (65536, 1, 1, 0, 2), (2, 1, 1 << 30, 0, 2),
        (1024, 8, 1, 1 << 20, 2), (32768, 8, 1, 0, 2),
        (1u64 << 63, u32::MAX as u64, 1, u64::MAX, 2),
        (16, 1, 1, 0, 1), (16384, 8, 1, 0, 1),
    ] {
        assert_eq!(gshim_scrypt_validate(n, r, p, maxmem) as i32, expected);
        assert_eq!(gshim_scrypt_check(n, r, p, maxmem), i32::from(expected == 1));
        assert_eq!(scrypt_params(n, r, p, maxmem).is_some(), expected == 1);
    }
}
