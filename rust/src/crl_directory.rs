use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex};

#[derive(Debug, Default)]
struct Cache {
    next: HashMap<(usize, u32), usize>,
    lists: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug)]
pub(crate) struct CrlDirectory {
    directories: Vec<PathBuf>,
    cache: Mutex<Option<Cache>>,
    available: Condvar,
}

struct CacheLease<'a> {
    directory: &'a CrlDirectory,
    cache: Option<Cache>,
}

impl Drop for CacheLease<'_> {
    fn drop(&mut self) {
        let mut state = self.directory.cache.lock().unwrap_or_else(|error| error.into_inner());
        *state = self.cache.take();
        self.directory.available.notify_one();
    }
}

impl CrlDirectory {
    pub(crate) fn new(directories: Vec<PathBuf>) -> Self {
        let mut unique = Vec::new();
        for dir in directories {
            if !dir.as_os_str().is_empty() && !unique.contains(&dir) { unique.push(dir); }
        }
        Self { directories: unique, cache: Mutex::new(Some(Cache::default())), available: Condvar::new() }
    }

    pub(crate) fn lookup(&self, issuer: &[u8], has_cached_issuer: bool) -> io::Result<Vec<Vec<u8>>> {
        let canonical = crate::crl_name::canonical_directory_name(issuer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid issuer name"))?;
        let hash = crate::crl_name::hashed_directory_name(issuer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid issuer name"))?;
        let mut state = self.cache.lock().map_err(|_| io::Error::other("CRL directory cache poisoned"))?;
        while state.is_none() {
            state = self.available.wait(state).map_err(|_| io::Error::other("CRL directory cache poisoned"))?;
        }
        let mut lease = CacheLease { directory: self, cache: state.take() };
        drop(state);
        let cache = lease.cache.as_mut().expect("cache lease owns the cache");
        for (index, directory) in self.directories.iter().enumerate() {
            let mut suffix = *cache.next.get(&(index, hash)).unwrap_or(&0);
            loop {
                let path = directory.join(format!("{hash:08x}.r{suffix}"));
                match fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                    Err(error) => return Err(error),
                    Ok(_) => {}
                }
                match fs::metadata(&path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {},
                    Err(error) => return Err(error),
                    Ok(metadata) if !metadata.is_file() => return Err(io::Error::new(io::ErrorKind::InvalidData, "CRL path is not a regular file")),
                    Ok(_) => {
                        let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&path)?;
                        if !file.metadata()?.is_file() { return Err(io::Error::new(io::ErrorKind::InvalidData, "CRL path is not a regular file")); }
                        let mut bytes = Vec::new();
                        file.read_to_end(&mut bytes)?;
                        for pem in x509_parser::pem::Pem::iter_from_buffer(&bytes).flatten() {
                            if pem.label != "X509 CRL" { continue; }
                            let Ok((rest, crl)) = x509_parser::parse_x509_crl(&pem.contents) else { continue; };
                            if !rest.is_empty() { continue; }
                            let Some(name) = crate::crl_name::canonical_directory_name(crl.issuer().as_raw()) else { continue; };
                            if !cache.lists.iter().any(|(_, der)| der == &pem.contents) {
                                cache.lists.push((name, pem.contents));
                            }
                        }
                    }
                }
                suffix = suffix.checked_add(1).ok_or_else(|| io::Error::other("CRL suffix overflow"))?;
                cache.next.insert((index, hash), suffix);
            }
            if suffix != 0 {
                let matched: Vec<_> = cache.lists.iter().filter(|(name, _)| name == &canonical).map(|(_, der)| der.clone()).collect();
                if !matched.is_empty() || has_cached_issuer { return Ok(matched); }
            }
        }
        Ok(Vec::new())
    }
}
