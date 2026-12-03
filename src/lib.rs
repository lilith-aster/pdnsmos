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
    dnsdist::{DNSQuestion, DNSResponse, Packet, is_public_address},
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
pub unsafe extern "C" fn ruder_load_site_rule(path: *const c_char) -> *const DomainMatcher {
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
        let Some(rule) = (unsafe { rule.as_ref() }) else {
            return false;
        };
        q.get_qname_full()
            .is_some_and(|name| rule.match_domain(&name))
    })
}

static LOADED_IP: Mutex<BTreeMap<PathBuf, &'static IpMatcher>> = Mutex::new(BTreeMap::new());

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_load_ip_rule(path: *const c_char) -> *const IpMatcher {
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
        let Some(rule) = (unsafe { rule.as_ref() }) else {
            return false;
        };
        let Some(pack) = Packet::new(&q) else {
            return false;
        };
        let matches = pack.answer_addresses().any(|ip| rule.matches(ip));
        matches
    })
}

/// # Safety
/// A non-null pointer must refer to the live response provided by dnsdist.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_reject_public_response(response: DNSResponse) -> bool {
    ffi_guard(true, || {
        let q = response.question_view();
        let Some(packet) = Packet::new(&q) else {
            return true;
        };
        let mut addresses = packet.answer_addresses();
        addresses.any(|ip| !is_public_address(ip))
    })
}

/// # Safety
/// `expr` must point to a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_load_nftset_target(expr: *const c_char) -> *mut Mutex<NftTarget> {
    ffi_guard(ptr::null_mut(), || {
        if expr.is_null() {
            return ptr::null_mut();
        }
        let result = unsafe { CStr::from_ptr(expr) }
            .to_str()
            .map_err(anyhow::Error::from)
            .and_then(NftTarget::new);
        let Ok(target) =
            result.inspect_err(|err| eprintln!("Failed to parse nftset target: {err:#}"))
        else {
            return ptr::null_mut();
        };
        Box::into_raw(Box::new(Mutex::new(target)))
    })
}

/// # Safety
/// A non-null `target` must be an owned handle from `ruder_load_nftset_target`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_free_nftset_target(target: *mut Mutex<NftTarget>) {
    ffi_guard((), || {
        if !target.is_null() {
            drop(unsafe { Box::from_raw(target) });
        }
    })
}

/// # Safety
/// Non-null pointers must be a live response, nftset target and IP matcher.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_commit_to_nftset(
    response: DNSResponse,
    target: *const Mutex<NftTarget>,
    rule: *const IpMatcher,
    include: bool,
) -> bool {
    ffi_guard(true, || {
        let Some(target) = (unsafe { target.as_ref() }) else {
            return true;
        };
        let Ok(mut target) = target.lock() else {
            return true;
        };
        let q = response.question_view();
        let name = target.uses_comment().then(|| q.get_qname_full()).flatten();
        let comment = name.as_deref().unwrap_or_default().as_bytes();
        let Some(pack) = Packet::new(&q) else {
            return false;
        };
        let rule = unsafe { rule.as_ref() };
        let addresses = pack
            .answer_addresses()
            .filter(|ip| rule.is_none_or(|rule| rule.matches(*ip) == include));
        target
            .run(addresses, comment)
            .inspect_err(|err| eprintln!("Failed to commit to nftset: {err:#}"))
            .is_err()
    })
}

/// # Safety
/// Non-null arguments must be a live response and NUL-terminated tag names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_rolling_tags(
    response: DNSResponse,
    a: *const c_char,
    b: *const c_char,
    c: *const c_char,
) {
    ffi_guard((), || {
        response.question_view().roll_tags(a, b, c);
    })
}
