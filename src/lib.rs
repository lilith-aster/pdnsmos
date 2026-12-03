use std::{
    collections::BTreeMap,
    ffi::{CStr, c_char},
    fs::File,
    io::BufReader,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    ptr,
    sync::Mutex,
};

use crate::{
    dnsdist::{DNSQuestion, Packet},
    domain::DomainMatcher,
    ip::IpMatcher,
    nftset::NftTarget,
};
mod dnsdist;
mod domain;
mod ip;
mod nftset;

fn ffi_guard<T>(fallback: T, run: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(run)).unwrap_or(fallback)
}

static LOADED_GEOSITE: Mutex<BTreeMap<PathBuf, &'static DomainMatcher>> =
    Mutex::new(BTreeMap::new());

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_load_site_rule(path: *const i8) -> *const DomainMatcher {
    ffi_guard(ptr::null(), || {
        if path.is_null() {
            return ptr::null();
        }
        let Ok(path) = unsafe { CStr::from_ptr(path) }.to_str().map(PathBuf::from) else {
            return ptr::null();
        };
        let Ok(mut cache) = LOADED_GEOSITE.lock() else {
            return ptr::null();
        };
        if let Some(r) = cache.get(&path) {
            return ptr::from_ref(*r);
        }
        let Ok(file) = File::options()
            .read(true)
            .create(false)
            .write(false)
            .open(&path)
            .inspect_err(|err| {
                eprintln!(
                    "File {} cannot be open with error {err}",
                    path.as_os_str().to_str().unwrap_or("?")
                );
            })
        else {
            return ptr::null();
        };
        let Ok(r) = DomainMatcher::from_reader(BufReader::new(file)).inspect_err(|err| {
            eprintln!(
                "File {} cannot be parse with error {err}",
                path.as_os_str().to_str().unwrap_or("?")
            );
        }) else {
            return ptr::null();
        };
        let r = Box::leak(Box::new(r));
        cache.insert(path, r);
        r
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_match_query_for_site_rule(
    q: DNSQuestion,
    rule: *const DomainMatcher,
) -> bool {
    ffi_guard(false, || {
        let rule: &'static _ = unsafe { &*rule };
        q.get_qname_full()
            .is_some_and(|name| rule.match_domain(&name))
    })
}

static LOADED_IP: Mutex<BTreeMap<PathBuf, &'static IpMatcher>> = Mutex::new(BTreeMap::new());

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_load_ip_rule(path: *const i8) -> *const IpMatcher {
    ffi_guard(ptr::null(), || {
        if path.is_null() {
            return ptr::null();
        }
        let Ok(path) = unsafe { CStr::from_ptr(path) }.to_str().map(PathBuf::from) else {
            return ptr::null();
        };
        let Ok(mut cache) = LOADED_IP.lock() else {
            return ptr::null();
        };
        if let Some(r) = cache.get(&path) {
            return ptr::from_ref(*r);
        }
        let Ok(file) = File::options()
            .read(true)
            .create(false)
            .write(false)
            .open(&path)
            .inspect_err(|err| {
                eprintln!(
                    "File {} cannot be open with error {err}",
                    path.as_os_str().to_str().unwrap_or("?")
                );
            })
        else {
            return ptr::null();
        };
        let Ok(r) = IpMatcher::from_reader(BufReader::new(file)).inspect_err(|err| {
            eprintln!(
                "File {} cannot be parse with error {err}",
                path.as_os_str().to_str().unwrap_or("?")
            );
        }) else {
            return ptr::null();
        };
        let r = Box::leak(Box::new(r));
        cache.insert(path, r);
        r
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_match_query_for_ip_rule(
    q: DNSQuestion,
    rule: *const IpMatcher,
) -> bool {
    ffi_guard(false, || {
        let rule: &'static _ = unsafe { &*rule };
        let Some(pack) = Packet::new(q) else {
            return false;
        };
        pack.answers()
            .find(|r| r.as_ip().is_some_and(|ip| rule.matches(ip)))
            .is_some()
    })
}

/// # Safety
/// `expr` must point to a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_load_nftset_target(expr: *const c_char) -> *mut NftTarget {
    ffi_guard(ptr::null_mut(), || {
        let result = unsafe { CStr::from_ptr(expr) }
            .to_str()
            .map_err(anyhow::Error::from)
            .and_then(NftTarget::new);
        let Ok(target) =
            result.inspect_err(|err| eprintln!("Failed to parse nftset target: {err:#}"))
        else {
            return ptr::null_mut();
        };
        Box::into_raw(Box::new(target))
    })
}

/// # Safety
/// A non-null `target` must be an owned handle from `ruder_load_nftset_target`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_free_nftset_target(target: *mut NftTarget) {
    ffi_guard((), || {
        if !target.is_null() {
            drop(unsafe { Box::from_raw(target) });
        }
    })
}

/// # Safety
/// `q` must be a live dnsdist question. `target` must be a live, exclusively used target handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_commit_to_nftset(q: DNSQuestion, target: *mut NftTarget) -> bool {
    ffi_guard(true, || {
        let target = unsafe { &mut *target };
        let name = target.uses_comment().then(|| q.get_qname_full()).flatten();
        let comment = name.as_deref().unwrap_or_default().as_bytes();
        let Some(pack) = Packet::new(q) else {
            return false;
        };
        target
            .run(pack.answers().filter_map(|record| record.as_ip()), comment)
            .inspect_err(|err| eprintln!("Failed to commit to nftset: {err:#}"))
            .is_err()
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_rolling_tags(
    mut q: DNSQuestion,
    a: *const i8,
    b: *const i8,
    c: *const i8,
) {
    ffi_guard((), || {
        q.roll_tags(a, b, c);
    })
}
