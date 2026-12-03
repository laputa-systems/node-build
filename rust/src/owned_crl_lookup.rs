use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use crate::crl_directory::CrlDirectory;
use crate::ffi::{Castable, OwnershipArc, free_arc, to_arc_const_ptr, try_slice};
use crate::panic::ffi_panic_boundary;

#[derive(Debug)]
pub struct rustls_crl_directory { _private: [u8; 0] }
impl Castable for rustls_crl_directory {
    type Ownership = OwnershipArc;
    type RustType = CrlDirectory;
}

impl webpki::CrlLookup for CrlDirectory {
    fn lookup(&self, issuer: &[u8], has_cached_issuer: bool) -> Result<Vec<Vec<u8>>, webpki::Error> {
        CrlDirectory::lookup(self, &crate::crl_name::der_sequence(issuer), has_cached_issuer)
            .map_err(|_| webpki::Error::UnknownRevocationStatus)
    }
}

/// # Safety
/// `data` must point to `len` readable bytes when `len` is nonzero.
#[no_mangle]
pub unsafe extern "C" fn rustls_crl_directory_new(data: *const u8, len: usize) -> *const rustls_crl_directory {
    ffi_panic_boundary! {
        let data = try_slice!(data, len);
        let paths = data.split(|&byte| byte == b':').filter(|part| !part.is_empty())
            .map(|part| PathBuf::from(OsString::from_vec(part.to_vec()))).collect();
        to_arc_const_ptr(CrlDirectory::new(paths))
    }
}

/// # Safety
/// `directory` must be null or an owned live handle returned by `rustls_crl_directory_new`.
#[no_mangle]
pub unsafe extern "C" fn rustls_crl_directory_free(directory: *const rustls_crl_directory) {
    ffi_panic_boundary! { free_arc(directory); }
}
