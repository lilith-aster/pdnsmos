mod ffi {
    #![allow(
        unused,
        non_upper_case_globals,
        non_camel_case_types,
        non_snake_case,
        clippy::unreadable_literal
    )]
    pub const SELECTION_ANSWER: u8 = 1;
    std::include!("./dnsdist_lua_ffi_interface.rs");
}
use std::{
    ffi::{CStr, CString, c_char},
    net::{IpAddr, Ipv4Addr},
    ptr::{self, NonNull},
    slice,
};

#[allow(clippy::wildcard_imports)]
use ffi::*;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct DNSQuestion {
    inner: *mut ffi::dnsdist_ffi_dnsquestion_t,
}
impl DNSQuestion {
    pub fn get_qname_full(&self) -> Option<String> {
        if self.inner.is_null() {
            return None;
        }
        let mut name = ptr::null();
        let mut len = 0;
        unsafe { dnsdist_ffi_dnsquestion_get_qname_raw(self.inner, &raw mut name, &raw mut len) };
        if name.is_null() || !(1..=255).contains(&len) {
            return None;
        }
        dotted_name(unsafe { slice::from_raw_parts(name.cast(), len) })
    }

    pub fn roll_tags(&mut self, a: *const c_char, b: *const c_char, c: *const c_char) {
        if self.inner.is_null() {
            return;
        }

        let get_tag = |tag: *const c_char| -> Option<CString> {
            if tag.is_null() {
                return None;
            }
            let value = unsafe { dnsdist_ffi_dnsquestion_get_tag(self.inner, tag) };
            if value.is_null() {
                return None;
            }
            // dnsdist invalidates borrowed tag values as soon as the tags change.
            Some(unsafe { CStr::from_ptr(value) }.to_owned())
        };
        let values = [get_tag(c), get_tag(a), get_tag(b)];
        for (tag, value) in [a, b, c].into_iter().zip(values) {
            if tag.is_null() {
                continue;
            }
            unsafe {
                match value {
                    Some(value) => dnsdist_ffi_dnsquestion_set_tag(self.inner, tag, value.as_ptr()),
                    None => dnsdist_ffi_dnsquestion_unset_tag(self.inner, tag),
                }
            }
        }
    }
}

#[repr(transparent)]
pub struct DNSResponse {
    inner: *mut ffi::dnsdist_ffi_dnsresponse_t,
}

impl DNSResponse {
    pub fn question_view(&self) -> DNSQuestion {
        // dnsdist allows its common question accessors (packet, qname and tags)
        // to take a response handle. Do not use question-only functions here.
        DNSQuestion {
            inner: self.inner.cast(),
        }
    }
}

/// Convert an uncompressed wire name to a dotted name. Decimal escapes keep
/// literal dots in labels distinct from separators, including in suffix rules.
fn dotted_name(mut wire: &[u8]) -> Option<String> {
    let mut name = String::with_capacity(wire.len());
    loop {
        let (&len, rest) = wire.split_first()?;
        match len {
            0 => return rest.is_empty().then_some(name),
            1..=63 => {
                let (label, remainder) = rest.split_at_checked(len as usize)?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &byte in label {
                    match byte {
                        b'!'..=b'~' if byte != b'.' && byte != b'\\' => name.push(char::from(byte)),
                        _ => {
                            name.push('\\');
                            name.push(char::from(b'0' + byte / 100));
                            name.push(char::from(b'0' + byte / 10 % 10));
                            name.push(char::from(b'0' + byte % 10));
                        }
                    }
                }
                wire = remainder;
            }
            _ => return None,
        }
    }
}

/// Addresses unsuitable for a public resolver's answer, including the most
/// common special-purpose ranges and IPv4-mapped equivalents.
pub fn is_public_address(ip: IpAddr) -> bool {
    fn public_v4(ip: Ipv4Addr) -> bool {
        let [a, b, c, d] = ip.octets();
        !matches!(
            (a, b, c, d),
            (0 | 10 | 127 | 224..=255, _, _, _)
                | (100, 64..=127, _, _)
                | (169, 254, _, _)
                | (172, 16..=31, _, _)
                | (192, 0, 0, 0..=8 | 11..=255)
                | (192, 0, 2, _)
                | (192, 88, 99, _)
                | (192, 168, _, _)
                | (198, 18..=19, _, _)
                | (198, 51, 100, _)
                | (203, 0, 113, _)
        )
    }
    match ip {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or_else(
            || {
                let [first, second, ..] = ip.segments();
                matches!(first, 0x2000..=0x3fff)
                    && !matches!(
                        (first, second),
                        (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                    )
            },
            public_v4,
        ),
    }
}

#[derive(Debug)]
pub struct Packet<'q> {
    ptr: NonNull<dnsdist_ffi_dnspacket_t>,
    data: &'q [u8],
}

impl Drop for Packet<'_> {
    fn drop(&mut self) {
        unsafe { dnsdist_ffi_dnspacket_free(self.ptr.as_ptr()) };
    }
}

impl<'q> Packet<'q> {
    pub fn new(q: &'q DNSQuestion) -> Option<Self> {
        if q.inner.is_null() {
            return None;
        }
        unsafe {
            let len = dnsdist_ffi_dnsquestion_get_size(q.inner);
            if !(12..=65535).contains(&len) {
                return None;
            }
            let base = dnsdist_ffi_dnsquestion_get_header(q.inner).cast::<u8>();
            if base.is_null() {
                return None;
            }
            let mut pack = ptr::null_mut();
            if !dnsdist_ffi_dnspacket_parse(base.cast(), len, &raw mut pack) {
                return None;
            }
            Some(Self {
                ptr: NonNull::new(pack)?,
                data: slice::from_raw_parts(base, len),
            })
        }
    }

    fn address(&self, index: usize) -> Option<IpAddr> {
        let packet = self.ptr.as_ptr();
        let (kind, len, offset) = unsafe {
            if dnsdist_ffi_dnspacket_get_record_class(packet, index) != CLASS_IN {
                return None;
            }
            (
                dnsdist_ffi_dnspacket_get_record_type(packet, index),
                dnsdist_ffi_dnspacket_get_record_content_length(packet, index) as usize,
                dnsdist_ffi_dnspacket_get_record_content_offset(packet, index) as usize,
            )
        };
        let content = self.data.get(offset..offset.checked_add(len)?)?;
        match kind {
            TYPE_A => Some(IpAddr::V4((*content.as_array()?).into())),
            TYPE_AAAA => Some(IpAddr::V6((*content.as_array()?).into())),
            _ => None,
        }
    }

    /// DNSPacketOverlay stores the question separately, then records in wire order.
    pub fn answer_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let count = unsafe {
            dnsdist_ffi_dnspacket_get_records_count_in_section(self.ptr.as_ptr(), SELECTION_ANSWER)
        };
        (0..usize::from(count)).filter_map(|index| self.address(index))
    }
}

#[cfg(test)]
mod tests {
    use super::{dotted_name, is_public_address};

    #[test]
    fn public_answer_filter_covers_both_address_families() {
        for ip in [
            "127.0.0.1",
            "100.64.1.2",
            "192.168.1.2",
            "::ffff:10.1.2.3",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(!is_public_address(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "192.0.0.9", "2606:4700::1111"] {
            assert!(is_public_address(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn handles_root_and_escapes_bytes_inside_labels() {
        assert_eq!(dotted_name(&[0]).as_deref(), Some(""));
        assert_eq!(
            dotted_name(b"\x03a.b\x01\0\0").as_deref(),
            Some(r"a\046b.\000")
        );
        assert!(dotted_name(b"\x03ab").is_none());
        assert!(dotted_name(&[0, 0]).is_none());
    }
}
