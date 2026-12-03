//! Linux cgroup headroom used by experimental RSA admission.
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
enum Version { V1, V2 }

// Decode the octal escapes used by /proc mountinfo. Reject malformed paths;
// interpreting an unrecognized mount as unconstrained would bypass admission.
fn mount_path(input: &str) -> Option<PathBuf> {
    if input.len() > 4096 { return None; }
    let mut out = Vec::new();
    out.try_reserve_exact(input.len()).ok()?;
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'\\' {
            let a = bytes.next()?.checked_sub(b'0')?;
            let b = bytes.next()?.checked_sub(b'0')?;
            let c = bytes.next()?.checked_sub(b'0')?;
            if a > 3 || b > 7 || c > 7 { return None; }
            out.push(a * 64 + b * 8 + c);
        } else { out.push(byte); }
    }
    use std::os::unix::ffi::OsStringExt;
    let path = PathBuf::from(std::ffi::OsString::from_vec(out));
    if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) { return None; }
    Some(path)
}

fn join_path(base: &Path, child: &Path) -> Option<PathBuf> {
    if child.is_absolute() || child.components().any(|c| matches!(c, std::path::Component::ParentDir)) { return None; }
    let len = base.as_os_str().len().checked_add(child.as_os_str().len())?.checked_add(1)?;
    if len > 8192 { return None; }
    let mut path = std::ffi::OsString::new();
    path.try_reserve_exact(len).ok()?;
    path.push(base.as_os_str());
    if !base.as_os_str().as_encoded_bytes().ends_with(b"/") { path.push("/"); }
    path.push(child.as_os_str());
    Some(PathBuf::from(path))
}

fn location(membership: &str, mounts: &str) -> Option<(Version, PathBuf, PathBuf)> {
    let mut best: Option<(usize, Version, PathBuf, PathBuf)> = None;
    for line in membership.lines() {
        let mut fields = line.splitn(3, ':');
        let _id = fields.next()?;
        let controllers = fields.next()?;
        let group = mount_path(fields.next()?)?;
        let version = if controllers.is_empty() { Version::V2 }
            else if controllers.split(',').any(|c| c == "memory") { Version::V1 }
            else { continue };
        for mount in mounts.lines() {
            let (before, after) = mount.split_once(" - ")?;
            let mut pre = before.split_whitespace();
            let root = mount_path(pre.nth(3)?)?;
            let mountpoint = mount_path(pre.next()?)?;
            let mut post = after.split_whitespace();
            let fs = post.next()?;
            let _source = post.next()?;
            let options = post.next()?;
            let matches = match version {
                Version::V2 => fs == "cgroup2",
                Version::V1 => fs == "cgroup" && options.split(',').any(|c| c == "memory"),
            };
            if !matches { continue; }
            if let Ok(relative) = group.strip_prefix(&root) {
                if mountpoint.as_os_str().len().checked_add(relative.as_os_str().len())? > 4096 { return None; }
                let depth = root.components().count();
                if best.as_ref().is_none_or(|entry| depth > entry.0) {
                    let leaf = join_path(&mountpoint, relative)?;
                    best = Some((depth, version, mountpoint, leaf));
                }
            }
        }
    }
    best.map(|(_, v, root, leaf)| (v, root, leaf))
}

fn limit(value: &str) -> Option<Option<u64>> {
    let value = value.trim();
    if value == "max" { Some(None) } else { Some(Some(value.parse().ok()?)) }
}

/// Resolve and walk all visible ancestors, refusing any missing or malformed
/// controller reading. `read` returns file contents rather than host state so
/// the exact same logic can be exercised with bounded fixtures.
pub(crate) fn remaining<F>(membership: &str, mounts: &str, mut read: F) -> Option<u64>
where F: FnMut(&Path) -> Option<String> {
    let (version, root, mut group) = location(membership, mounts)?;
    let mut available = u64::MAX;
    loop {
        let (current_file, limits): (&str, &[&str]) = match version {
            Version::V1 => ("memory.usage_in_bytes", &["memory.limit_in_bytes", "memory.soft_limit_in_bytes"]),
            Version::V2 => ("memory.current", &["memory.max", "memory.high"]),
        };
        let current_path = join_path(&group, Path::new(current_file))?;
        let current: u64 = read(&current_path)?.trim().parse().ok()?;
        for name in limits {
            let limit_path = join_path(&group, Path::new(name))?;
            if let Some(bound) = limit(&read(&limit_path)?)? {
                available = available.min(bound.saturating_sub(current));
            }
        }
        if group == root { break; }
        if !group.pop() || !group.starts_with(&root) { return None; }
    }
    Some(available)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    #[test]
    fn applies_parent_limits_and_fails_closed_on_missing_data() {
        let membership = "0::/team/job\n";
        let mounts = "4 1 0:30 / /cg rw - cgroup2 cgroup rw\n";
        let files = HashMap::from([
            ("/cg/team/job/memory.current", "10"), ("/cg/team/job/memory.max", "max"), ("/cg/team/job/memory.high", "max"),
            ("/cg/team/memory.current", "60"), ("/cg/team/memory.max", "100"), ("/cg/team/memory.high", "max"),
            ("/cg/memory.current", "300"), ("/cg/memory.max", "1000"), ("/cg/memory.high", "max"),
        ]);
        let get = |path: &Path| files.get(path.to_str()?).map(|s| s.to_string());
        assert_eq!(remaining(membership, mounts, get), Some(40));
        assert_eq!(remaining(membership, mounts, |p| if p.ends_with("memory.high") { None } else { get(p) }), None);
    }
    #[test]
    fn v1_combined_controllers_and_soft_limit() {
        let membership = "3:cpu,cpuacct:/other\n4:memory:/team\n";
        let mounts = "4 1 0:30 / /mem rw - cgroup cgroup rw,memory\n";
        let files = HashMap::from([
            ("/mem/team/memory.usage_in_bytes", "15"),
            ("/mem/team/memory.limit_in_bytes", "100"),
            ("/mem/team/memory.soft_limit_in_bytes", "30"),
            ("/mem/memory.usage_in_bytes", "40"),
            ("/mem/memory.limit_in_bytes", "100"),
            ("/mem/memory.soft_limit_in_bytes", "90"),
        ]);
        let get = |path: &Path| files.get(path.to_str()?).map(|s| s.to_string());
        assert_eq!(remaining(membership, mounts, get), Some(15));
        assert_eq!(remaining("1:cpu:/\n", mounts, get), None);
    }
    #[test]
    fn bounded_join_preserves_root_and_rejects_escape() {
        assert_eq!(join_path(Path::new("/"), Path::new("memory.max")), Some(PathBuf::from("/memory.max")));
        assert_eq!(join_path(Path::new("/cg/group"), Path::new("memory.max")), Some(PathBuf::from("/cg/group/memory.max")));
        assert_eq!(join_path(Path::new("/cg"), Path::new("../memory.max")), None);
        assert_eq!(join_path(Path::new("/cg"), Path::new("/other")), None);
        assert_eq!(join_path(Path::new("/cg"), Path::new(&"x".repeat(8192))), None);
    }
    #[test]
    fn resolves_subtree_mount_and_escaped_mountpoint() {
        let mounts = "4 1 0:30 /tenant /cg\\040space rw - cgroup2 cgroup rw\n";
        let (_, root, leaf) = location("0::/tenant/job\n", mounts).unwrap();
        assert_eq!(root, PathBuf::from("/cg space"));
        assert_eq!(leaf, PathBuf::from("/cg space/job"));
        assert!(location("0::/other\n", mounts).is_none());
    }
}
