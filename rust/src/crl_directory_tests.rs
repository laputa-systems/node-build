mod tests {
    use crate::crl_directory::CrlDirectory;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
        data: PathBuf,
        issuer: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
            let root = repo.join(".work/tmp").join(format!("crl-lookup-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir_all(&root).unwrap();
            let data = repo.join("tests/fixtures/tls/crl");
            let pem = std::fs::read(data.join("ca.pem")).unwrap();
            let cert = x509_parser::pem::Pem::iter_from_buffer(&pem).next().unwrap().unwrap();
            let (_, cert) = x509_parser::parse_x509_certificate(&cert.contents).unwrap();
            Self { root, data, issuer: cert.subject().as_raw().to_vec() }
        }
        fn dir(&self, name: &str) -> PathBuf {
            let dir = self.root.join(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        }
        fn copy(&self, name: &str, dir: &Path, suffix: usize) {
            std::fs::copy(self.data.join(name), dir.join(format!("6b8544ea.r{suffix}"))).unwrap();
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { std::fs::remove_dir_all(&self.root).unwrap(); }
    }

    #[test]
    fn lookup_caches_loaded_lists_and_extends_after_a_gap() {
        let f = Fixture::new();
        let dir = f.dir("one");
        let store = CrlDirectory::new(vec![dir.clone()]);
        assert!(store.lookup(&f.issuer, false).unwrap().is_empty());
        f.copy("earlier.pem", &dir, 0);
        let first = store.lookup(&f.issuer, false).unwrap();
        assert_eq!(first.len(), 1);
        f.copy("revoked-crl.pem", &dir, 0);
        assert_eq!(store.lookup(&f.issuer, false).unwrap(), first);
        f.copy("revoked-crl.pem", &dir, 2);
        assert_eq!(store.lookup(&f.issuer, false).unwrap(), first);
        f.copy("revoked-crl.pem", &dir, 1);
        assert_eq!(store.lookup(&f.issuer, false).unwrap().len(), 2);
    }

    #[test]
    fn first_directory_with_matching_issuer_wins() {
        let f = Fixture::new();
        let first = f.dir("first");
        let second = f.dir("second");
        f.copy("direct-clean-crl.pem", &first, 0);
        f.copy("revoked-crl.pem", &second, 0);
        let store = CrlDirectory::new(vec![first.clone(), second]);
        let second_result = store.lookup(&f.issuer, false).unwrap();
        assert_eq!(second_result.len(), 1);
        let preloaded = CrlDirectory::new(vec![first.clone(), f.root.join("second")]);
        assert!(preloaded.lookup(&f.issuer, true).unwrap().is_empty());
        let fresh = CrlDirectory::new(vec![first.clone(), f.root.join("second")]);
        f.copy("earlier.pem", &first, 1);
        let first_result = fresh.lookup(&f.issuer, false).unwrap();
        assert_eq!(first_result.len(), 1);
        assert_ne!(first_result, second_result);
    }

    #[test]
    fn broken_symlinks_and_malformed_files_do_not_stop_scanning() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let dir = f.dir("one");
        symlink(f.root.join("missing"), dir.join("6b8544ea.r0")).unwrap();
        std::fs::write(dir.join("6b8544ea.r1"), b"not a CRL").unwrap();
        f.copy("revoked-crl.pem", &dir, 2);
        let store = CrlDirectory::new(vec![dir]);
        assert_eq!(store.lookup(&f.issuer, false).unwrap().len(), 1);
    }

    #[test]
    fn follows_hashed_symlinks_to_regular_crls() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let dir = f.dir("one");
        symlink(f.data.join("revoked-crl.pem"), dir.join("6b8544ea.r0")).unwrap();
        let store = CrlDirectory::new(vec![dir]);
        assert_eq!(store.lookup(&f.issuer, false).unwrap().len(), 1);
    }

    #[test]
    fn refuses_non_regular_hash_paths() {
        let f = Fixture::new();
        let dir = f.dir("one");
        std::fs::create_dir(dir.join("6b8544ea.r0")).unwrap();
        let store = CrlDirectory::new(vec![dir]);
        assert_eq!(store.lookup(&f.issuer, false).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn ignores_unrelated_special_files_and_rejects_matching_ones() {
        let f = Fixture::new();
        let dir = f.dir("one");
        assert!(std::process::Command::new("mkfifo").arg(dir.join("12345678.r0")).status().unwrap().success());
        let store = CrlDirectory::new(vec![dir.clone()]);
        assert!(store.lookup(&f.issuer, false).unwrap().is_empty());
        assert!(std::process::Command::new("mkfifo").arg(dir.join("6b8544ea.r0")).status().unwrap().success());
        assert_eq!(store.lookup(&f.issuer, false).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn canonical_name_and_duplicate_lists_match() {
        let f = Fixture::new();
        let dir = f.dir("one");
        f.copy("earlier.pem", &dir, 0);
        f.copy("earlier.pem", &dir, 1);
        let store = CrlDirectory::new(vec![dir]);
        let expected = store.lookup(&f.issuer, false).unwrap();
        assert_eq!(expected.len(), 1);
        let mut equivalent = f.issuer.clone();
        let offset = equivalent.windows(b"CRL Test CA".len()).position(|v| v == b"CRL Test CA").unwrap();
        equivalent[offset..offset + b"CRL Test CA".len()].make_ascii_lowercase();
        assert_eq!(store.lookup(&equivalent, false).unwrap(), expected);
    }

    #[test]
    fn concurrent_lookups_share_one_store_cache() {
        let f = Fixture::new();
        let dir = f.dir("one");
        f.copy("revoked-crl.pem", &dir, 0);
        let store = CrlDirectory::new(vec![dir]);
        std::thread::scope(|threads| {
            let first = threads.spawn(|| store.lookup(&f.issuer, false).unwrap());
            let second = threads.spawn(|| store.lookup(&f.issuer, false).unwrap());
            let first = first.join().unwrap();
            let second = second.join().unwrap();
            assert_eq!(first.len(), 1);
            assert_eq!(first, second);
        });
    }
}
