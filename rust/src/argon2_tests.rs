use super::gshim_argon2;

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks_exact(2).map(|b| {
        u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap()
    }).collect()
}

#[test]
fn rfc9106_variants_and_long_associated_data() {
    let message = [1u8; 32];
    let salt = [2u8; 16];
    let secret = [3u8; 8];
    let ad = [4u8; 12];
    for (algorithm, expected) in [
        (1, "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"),
        (2, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"),
        (3, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
    ] {
        let mut out = [0u8; 32];
        // SAFETY: all input and output buffers are valid and distinct.
        let result = unsafe { gshim_argon2(algorithm, message.as_ptr(), message.len(), salt.as_ptr(), salt.len(),
                                           4, 32, 3, 0x13, secret.as_ptr(), secret.len(), ad.as_ptr(), ad.len(),
                                           out.as_mut_ptr(), out.len()) };
        assert_eq!(result, 1);
        assert_eq!(out.as_slice(), hex(expected));
    }
    let mut out = [0u8; 32];
    let long_ad = [3u8; 33];
    // SAFETY: all input and output buffers are valid and distinct.
    let result = unsafe { gshim_argon2(3, b"p".as_ptr(), 1, b"12345678".as_ptr(), 8, 1, 32, 1, 0x13,
                                       std::ptr::null(), 0, long_ad.as_ptr(), long_ad.len(),
                                       out.as_mut_ptr(), out.len()) };
    assert_eq!(result, 1);
    assert_eq!(out.as_slice(), hex("0406a6c97aa1a139edd5fc0f6629758294ff915e397de0a4f01d969c4e051029"));
}

#[test]
fn invalid_parameters_fail_without_writing() {
    let mut out = [0x55u8; 32];
    // SAFETY: all input and output buffers are valid and distinct.
    let result = unsafe { gshim_argon2(3, std::ptr::null(), 0, b"12345678".as_ptr(), 8, 0, 8, 1, 0x13,
                                       std::ptr::null(), 0, std::ptr::null(), 0, out.as_mut_ptr(), out.len()) };
    assert_eq!(result, 2);
    assert_eq!(out, [0x55; 32]);
}

#[test]
fn invalid_parameter_diagnostics_preserve_node_provider_precedence() {
    const INVALID_THREAD_POOL_SIZE: i32 = 2;
    const INVALID_MEMORY_SIZE: i32 = 3;
    const INVALID_ITERATION_COUNT: i32 = 4;
    const INVALID_OUTPUT_LENGTH: i32 = 5;
    const INVALID_SALT_LENGTH: i32 = 6;
    let salt = [0u8; 16];
    let short_salt = [0u8; 7];
    let mut out = [0x55u8; 32];
    let mut diagnostic = |lanes, memory, iterations, salt: &[u8], out_len| {
        // SAFETY: all input and output buffers are valid and distinct.
        unsafe {
            gshim_argon2(3, b"p".as_ptr(), 1, salt.as_ptr(), salt.len(), lanes, memory,
                        iterations, 0x13, std::ptr::null(), 0, std::ptr::null(), 0,
                        out.as_mut_ptr(), out_len)
        }
    };
    assert_eq!(diagnostic(0, 16, 1, &salt, 32), INVALID_THREAD_POOL_SIZE);
    assert_eq!(diagnostic(1, 0, 1, &salt, 32), INVALID_MEMORY_SIZE);
    assert_eq!(diagnostic(1, 16, 0, &salt, 32), INVALID_ITERATION_COUNT);
    assert_eq!(diagnostic(1, 16, 1, &salt, 1), INVALID_OUTPUT_LENGTH);
    assert_eq!(diagnostic(1, 16, 1, &short_salt, 32), INVALID_SALT_LENGTH);
    assert_eq!(diagnostic(0, 0, 1, &salt, 32), INVALID_THREAD_POOL_SIZE);
    assert_eq!(diagnostic(0, 16, 0, &salt, 32), INVALID_ITERATION_COUNT);
    assert_eq!(diagnostic(1, 0, 0, &salt, 32), INVALID_ITERATION_COUNT);
    assert_eq!(diagnostic(1, 0, 1, &salt, 1), INVALID_MEMORY_SIZE);
    assert_eq!(diagnostic(1, 16, 0, &short_salt, 1), INVALID_SALT_LENGTH);
    assert_eq!(out, [0x55; 32]);
}
