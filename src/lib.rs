use std::{
    collections::BTreeMap,
    ffi::{CStr, c_char},
    fs::File,
    io::BufReader,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    ptr,
    sync::{Arc, Mutex, RwLock, Weak},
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

type Rule<T> = RwLock<Arc<T>>;
type RuleCache<T> = Mutex<BTreeMap<PathBuf, Weak<Rule<T>>>>;
type Parser<T> = fn(BufReader<File>) -> anyhow::Result<T>;

static LOADED_GEOSITE: RuleCache<DomainMatcher> = Mutex::new(BTreeMap::new());
static LOADED_IP: RuleCache<IpMatcher> = Mutex::new(BTreeMap::new());

fn read_rule<T>(path: &Path, parse: Parser<T>) -> anyhow::Result<T> {
    parse(BufReader::new(File::open(path)?))
}

fn load_rule<T>(cache: &RuleCache<T>, path: &Path, parse: Parser<T>) -> Option<Arc<Rule<T>>> {
    if let Some(rule) = cache.lock().ok()?.get(path).and_then(Weak::upgrade) {
        return Some(rule);
    }
    let parsed = read_rule(path, parse)
        .inspect_err(|err| eprintln!("Failed to load {}: {err:#}", path.display()))
        .ok()?;
    let mut cache = cache.lock().ok()?;
    cache.retain(|_, entry| entry.strong_count() != 0);
    let entry = cache.entry(path.to_path_buf()).or_default();
    if let Some(rule) = entry.upgrade() {
        return Some(rule);
    }
    let rule = Arc::new(RwLock::new(Arc::new(parsed)));
    *entry = Arc::downgrade(&rule);
    Some(rule)
}

fn reload_rules<T>(cache: &RuleCache<T>, parse: Parser<T>) -> bool {
    let entries = match cache.lock() {
        Ok(cache) => cache
            .iter()
            .filter_map(|(path, rule)| Some((path.clone(), rule.upgrade()?)))
            .collect::<Vec<_>>(),
        Err(_) => return false,
    };

    let mut success = true;
    for (path, rule) in entries {
        match read_rule(&path, parse) {
            Ok(parsed) => match rule.write() {
                Ok(mut current) => *current = Arc::new(parsed),
                Err(_) => success = false,
            },
            Err(err) => {
                eprintln!("Failed to reload {}: {err:#}", path.display());
                success = false;
            }
        }
    }
    success
}

unsafe fn load_rule_handle<T>(
    cache: &RuleCache<T>,
    path: *const c_char,
    parse: Parser<T>,
) -> *const Rule<T> {
    ffi_guard(ptr::null(), || {
        if path.is_null() {
            return ptr::null();
        }
        let Ok(path) = unsafe { CStr::from_ptr(path) }.to_str() else {
            return ptr::null();
        };
        load_rule(cache, Path::new(path), parse).map_or(ptr::null(), Arc::into_raw)
    })
}

unsafe fn release_rule_handle<T>(rule: *const Rule<T>) {
    ffi_guard((), || {
        if !rule.is_null() {
            drop(unsafe { Arc::from_raw(rule) });
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn ruder_reload_rules() -> bool {
    ffi_guard(false, || {
        let site = reload_rules(&LOADED_GEOSITE, DomainMatcher::from_reader);
        let ip = reload_rules(&LOADED_IP, IpMatcher::from_reader);
        site && ip
    })
}

/// # Safety
/// If non-null, the path must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_load_site_rule(path: *const c_char) -> *const Rule<DomainMatcher> {
    unsafe { load_rule_handle(&LOADED_GEOSITE, path, DomainMatcher::from_reader) }
}

/// # Safety
/// A non-null handle must be owned and returned by `ruder_load_site_rule`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_free_site_rule(rule: *const Rule<DomainMatcher>) {
    unsafe { release_rule_handle(rule) };
}

/// # Safety
/// Non-null arguments must be a live question and a live site rule handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_match_query_for_site_rule(
    q: DNSQuestion,
    rule: *const Rule<DomainMatcher>,
) -> bool {
    ffi_guard(false, || {
        let Some(rule) = unsafe { rule.as_ref() }.and_then(|rule| rule.read().ok()) else {
            return false;
        };
        q.get_qname_full()
            .is_some_and(|name| rule.match_domain(&name))
    })
}

/// # Safety
/// If non-null, the path must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_load_ip_rule(path: *const c_char) -> *const Rule<IpMatcher> {
    unsafe { load_rule_handle(&LOADED_IP, path, IpMatcher::from_reader) }
}

/// # Safety
/// A non-null handle must be owned and returned by `ruder_load_ip_rule`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_free_ip_rule(rule: *const Rule<IpMatcher>) {
    unsafe { release_rule_handle(rule) };
}

/// # Safety
/// Non-null arguments must be a live DNS handle and a live IP rule handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ruder_match_query_for_ip_rule(
    q: DNSQuestion,
    rule: *const Rule<IpMatcher>,
) -> bool {
    ffi_guard(false, || {
        let Some(rule) = unsafe { rule.as_ref() }.and_then(|rule| rule.read().ok()) else {
            return false;
        };
        let Some(pack) = Packet::new(&q) else {
            return false;
        };
        pack.answer_addresses().any(|ip| rule.matches(ip))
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
    rule: *const Rule<IpMatcher>,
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
        let rule = match unsafe { rule.as_ref() } {
            Some(rule) => match rule.read() {
                Ok(rule) => Some(Arc::clone(&rule)),
                Err(_) => return true,
            },
            None => None,
        };
        let addresses = pack.answer_addresses().filter(|ip| {
            rule.as_deref()
                .is_none_or(|rule| rule.matches(*ip) == include)
        });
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
