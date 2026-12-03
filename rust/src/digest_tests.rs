use super::{
    DigestHandle, gshim_digest_copy, gshim_digest_final, gshim_digest_free,
    gshim_digest_memory_size, gshim_digest_new, gshim_digest_update,
};

#[test]
fn reported_digest_memory_size_matches_the_box_payload_type() {
    assert_eq!(gshim_digest_memory_size(), core::mem::size_of::<DigestHandle>());
}

#[test]
fn sha3_copy_branches_without_consuming_the_source() {
    for (algorithm, size, rate) in [(4, 32, 136), (8, 48, 104), (5, 64, 72)] {
        let mut lengths = vec![0, 1, rate - 1, rate, rate + 1, 2 * rate, 2 * rate + 1];
        lengths.extend([135, 136, 137]);
        lengths.sort_unstable();
        lengths.dedup();
        for length in lengths {
            let prefix = vec![0x5a; length];
            let mut original_output = vec![0; size];
            let mut copied_output = vec![0; size];
            let mut expected_output = vec![0; size];
            // SAFETY: buffers are valid for their lengths, and each handle is freed once.
            unsafe {
                let original = gshim_digest_new(algorithm);
                let copy = gshim_digest_new(algorithm);
                let expected = gshim_digest_new(algorithm);
                assert_eq!(gshim_digest_update(original, prefix.as_ptr(), prefix.len()), 1);
                assert_eq!(gshim_digest_update(expected, prefix.as_ptr(), prefix.len()), 1);
                assert_eq!(gshim_digest_copy(copy, original), 1);
                assert_eq!(gshim_digest_update(copy, b"bc".as_ptr(), 2), 1);
                assert_eq!(gshim_digest_update(original, b"d".as_ptr(), 1), 1);
                assert_eq!(gshim_digest_update(expected, b"bc".as_ptr(), 2), 1);
                assert_eq!(gshim_digest_final(copy, copied_output.as_mut_ptr(), size), 1);
                assert_eq!(gshim_digest_final(expected, expected_output.as_mut_ptr(), size), 1);
                assert_eq!(copied_output, expected_output);
                assert_eq!(gshim_digest_final(original, original_output.as_mut_ptr(), size), 1);
                assert_ne!(original_output, copied_output);
                gshim_digest_free(original);
                gshim_digest_free(copy);
                gshim_digest_free(expected);
            }
        }
    }
}
