//! Process and host pressure inputs for experimental RSA generation admission.
use std::io::Read;
use std::path::Path;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn mach_port_deallocate(task: libc::mach_port_t, name: libc::mach_port_t) -> libc::kern_return_t;
}

fn read_bounded(path: &Path, max: u64) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let size = usize::try_from(max.checked_add(1)?).ok()?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).ok()?;
    bytes.resize(size, 0);
    let mut used = 0;
    loop {
        let n = file.read(&mut bytes[used..]).ok()?;
        if n == 0 { break; }
        used += n;
        if used == size { return None; }
    }
    bytes.truncate(used);
    String::from_utf8(bytes).ok()
}

fn rlimit(resource: libc::c_int) -> Option<u64> {
    let mut value = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: value is writable and initialized by a successful getrlimit.
    if unsafe { libc::getrlimit(resource, value.as_mut_ptr()) } != 0 { return None; }
    // SAFETY: getrlimit returned success.
    let value = unsafe { value.assume_init() };
    Some(value.rlim_cur as u64)
}

#[cfg(target_os = "linux")]
fn process_virtual_bytes() -> Option<u64> {
    let stat = read_bounded(Path::new("/proc/self/statm"), 4096)?;
    let pages: u64 = stat.split_whitespace().next()?.parse().ok()?;
    // SAFETY: sysconf has no pointer arguments.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages.checked_mul(u64::try_from(page_size).ok()?)
}

#[cfg(target_os = "macos")]
fn process_virtual_bytes() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info>::zeroed();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    // SAFETY: info has sufficient aligned storage and count matches its size.
    let result = unsafe { libc::task_info(libc::mach_task_self(), libc::MACH_TASK_BASIC_INFO,
        info.as_mut_ptr().cast(), &mut count) };
    if result != libc::KERN_SUCCESS || count < libc::MACH_TASK_BASIC_INFO_COUNT { return None; }
    // SAFETY: a successful call filled the requested task info.
    Some(unsafe { info.assume_init() }.virtual_size)
}

#[cfg(target_os = "linux")]
fn host_available() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::sysinfo>::uninit();
    // SAFETY: info is writable and initialized by successful sysinfo.
    if unsafe { libc::sysinfo(info.as_mut_ptr()) } != 0 { return None; }
    // SAFETY: sysinfo returned success.
    let info = unsafe { info.assume_init() };
    (info.freeram as u64).checked_mul(info.mem_unit as u64)
}

#[cfg(target_os = "macos")]
fn host_available() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: host is a Mach send right; info has aligned, correctly sized storage.
    let host = unsafe { libc::mach_host_self() };
    let result = unsafe { libc::host_statistics64(host, libc::HOST_VM_INFO64,
        info.as_mut_ptr().cast(), &mut count) };
    // SAFETY: release the send right returned by mach_host_self, even on failure.
    let released = unsafe { mach_port_deallocate(libc::mach_task_self(), host) };
    if result != libc::KERN_SUCCESS || released != libc::KERN_SUCCESS || count < libc::HOST_VM_INFO64_COUNT { return None; }
    // SAFETY: successful host_statistics64 initialized the requested structure.
    let info = unsafe { info.assume_init() };
    // Count only free pages; active and reclaimable pages are not guaranteed free.
    // SAFETY: sysconf has no pointer arguments.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::from(info.free_count).checked_mul(u64::try_from(page).ok()?)
}

pub(crate) fn available() -> Option<u64> {
    let mut result = host_available()?;
    let address_limit = rlimit(libc::RLIMIT_AS)?;
    if address_limit != libc::RLIM_INFINITY as u64 {
        result = result.min(address_limit.saturating_sub(process_virtual_bytes()?));
    }
    // Finite data-segment usage is not available on every supported target;
    // refuse rather than treat an unknown constrained budget as unlimited.
    if rlimit(libc::RLIMIT_DATA)? != libc::RLIM_INFINITY as u64 { return None; }
    #[cfg(target_os = "linux")]
    {
        let membership = read_bounded(Path::new("/proc/self/cgroup"), 1 << 20)?;
        let mounts = read_bounded(Path::new("/proc/self/mountinfo"), 1 << 20)?;
        let cgroup = crate::rsa_cgroup::remaining(&membership, &mounts,
            |path| read_bounded(path, 4096))?;
        result = result.min(cgroup);
    }
    (result != 0).then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_read_rejects_overlong_input() {
        assert_eq!(read_bounded(Path::new("/dev/null"), 16).as_deref(), Some(""));
        assert_eq!(read_bounded(Path::new("/dev/zero"), 16), None);
        assert_eq!(read_bounded(Path::new("/no-such-rsa-pressure-input"), 16), None);
    }
}
