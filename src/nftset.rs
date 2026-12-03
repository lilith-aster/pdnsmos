mod duration;

use std::{
    ffi::{CStr, CString},
    io,
    mem::MaybeUninit,
    net::IpAddr,
    os::fd::AsRawFd,
    ptr::NonNull,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};
use nftnl_sys as nftnl;

// 64 elements, each at most 320 bytes (key, timeout, expiration, userdata and attributes),
// fit below both the 16-bit nested attribute limit and this message buffer.
const ELEMENTS_PER_MESSAGE: usize = 64;
const RETRY_DELAY: Duration = Duration::from_secs(5);
const MESSAGE_BUFFER_SIZE: usize = 32 * 1024;
const NFT_MSG_NEWSET: u16 = ((libc::NFNL_SUBSYS_NFTABLES << 8) | libc::NFT_MSG_NEWSET) as u16;

#[repr(align(4))]
struct MessageBuffer([u8; MESSAGE_BUFFER_SIZE]);

impl MessageBuffer {
    fn new() -> Box<Self> {
        let mut buffer = Box::<Self>::new_uninit();
        // SAFETY: Self is an aligned byte array and zero is valid in every byte.
        unsafe {
            buffer.as_mut_ptr().write_bytes(0, 1);
            buffer.assume_init()
        }
    }

    fn message(&self) -> &[u8] {
        let len = u32::from_ne_bytes(self.0[..4].try_into().unwrap()) as usize;
        &self.0[..len.next_multiple_of(4)]
    }
}

struct SetName {
    family: u16,
    table: CString,
    name: CString,
}

impl SetName {
    fn parse(expr: &str) -> Result<Self> {
        let [family, table, name] = expr.split(',').collect::<Vec<_>>()[..] else {
            bail!("expected family,table,set");
        };
        let family = match family {
            "inet" => libc::NFPROTO_INET,
            "ip" => libc::NFPROTO_IPV4,
            "ip6" => libc::NFPROTO_IPV6,
            "bridge" => libc::NFPROTO_BRIDGE,
            "arp" => libc::NFPROTO_ARP,
            "netdev" => libc::NFPROTO_NETDEV,
            _ => bail!("unsupported nftables family {family:?}"),
        };
        ensure!(
            !table.is_empty() && table.len() < libc::NFT_TABLE_MAXNAMELEN as usize,
            "invalid nftables table name"
        );
        ensure!(
            !name.is_empty() && name.len() < libc::NFT_SET_MAXNAMELEN as usize,
            "invalid nftables set name"
        );
        Ok(Self {
            family: family as u16,
            table: CString::new(table)?,
            name: CString::new(name)?,
        })
    }

    fn lookup(&self, netlink: &Netlink) -> Result<u32> {
        let set = Set::named(self)?;
        let mut buffer = MessageBuffer::new();
        // SAFETY: the aligned buffer has space for the header and the bounded names.
        unsafe {
            let header = nftnl::nftnl_nlmsg_build_hdr(
                buffer.0.as_mut_ptr().cast(),
                libc::NFT_MSG_GETSET as u16,
                self.family,
                libc::NLM_F_ACK as u16,
                1,
            );
            nftnl::nftnl_set_nlmsg_build_payload(header, set.0.as_ptr());
        }
        let mut flags = None;
        netlink.exchange(buffer.message(), 1..2, |kind, message| {
            ensure!(
                kind == NFT_MSG_NEWSET && message.len() >= size_of::<libc::nlmsghdr>() + 4,
                "expected an nftables set reply"
            );
            let reply = Set::new()?;
            // SAFETY: exchange yields aligned, length-checked messages from the kernel.
            let result =
                unsafe { nftnl::nftnl_set_nlmsg_parse(message.as_ptr().cast(), reply.0.as_ptr()) };
            ensure!(result == 0, "could not parse nftables set reply");
            flags = Some(unsafe {
                nftnl::nftnl_set_get_u32(reply.0.as_ptr(), nftnl::NFTNL_SET_FLAGS as u16)
            });
            Ok(())
        })?;
        flags.context("missing nftables set reply")
    }

    fn append_elements<const N: usize>(
        &self,
        addresses: &[[u8; N]],
        timeout_ms: Option<u64>,
        userdata: &[u8],
        batch: &mut Vec<u8>,
        buffer: &mut MessageBuffer,
        seq: u32,
    ) -> Result<()> {
        let set = Set::named(self)?;
        for key in addresses {
            set.add(key, timeout_ms, userdata)?;
        }
        // SAFETY: the aligned buffer fits bounded names and at most 64 elements.
        unsafe {
            let header = nftnl::nftnl_nlmsg_build_hdr(
                buffer.0.as_mut_ptr().cast(),
                libc::NFT_MSG_NEWSETELEM as u16,
                self.family,
                (libc::NLM_F_CREATE | libc::NLM_F_ACK) as u16,
                seq,
            );
            nftnl::nftnl_set_elems_nlmsg_build_payload(header, set.0.as_ptr());
        }
        batch.extend_from_slice(buffer.message());
        Ok(())
    }
}

struct Set(NonNull<nftnl::nftnl_set>);

impl Set {
    fn new() -> Result<Self> {
        Ok(Self(
            NonNull::new(unsafe { nftnl::nftnl_set_alloc() })
                .context("could not allocate libnftnl set")?,
        ))
    }

    fn named(name: &SetName) -> Result<Self> {
        let set = Self::new()?;
        // SAFETY: the set and C strings are live. libnftnl copies both names.
        unsafe {
            let set = set.0.as_ptr();
            nftnl::nftnl_set_set_u32(set, nftnl::NFTNL_SET_FAMILY as u16, name.family.into());
            for (attr, value) in [
                (nftnl::NFTNL_SET_TABLE, &name.table),
                (nftnl::NFTNL_SET_NAME, &name.name),
            ] {
                ensure!(
                    nftnl::nftnl_set_set_str(set, attr as u16, value.as_ptr()) == 0,
                    "could not allocate libnftnl set name"
                );
            }
        }
        Ok(set)
    }

    fn add(&self, key: &[u8], timeout_ms: Option<u64>, userdata: &[u8]) -> Result<()> {
        let element = NonNull::new(unsafe { nftnl::nftnl_set_elem_alloc() })
            .context("could not allocate libnftnl set element")?;
        // SAFETY: set takes ownership of the element and libnftnl copies the attributes.
        unsafe {
            let element = element.as_ptr();
            nftnl::nftnl_set_elem_add(self.0.as_ptr(), element);
            for (attr, value) in [
                (nftnl::NFTNL_SET_ELEM_KEY, key),
                (nftnl::NFTNL_SET_ELEM_USERDATA, userdata),
            ] {
                if !value.is_empty() {
                    ensure!(
                        nftnl::nftnl_set_elem_set(
                            element,
                            attr as u16,
                            value.as_ptr().cast(),
                            value.len() as u32,
                        ) == 0,
                        "could not set libnftnl element attribute {attr}"
                    );
                }
            }
            if let Some(ms) = timeout_ms {
                // Expiration makes the kernel (6.12+) refresh an existing element's
                // remaining lifetime; NLM_F_CREATE without NLM_F_EXCL turns the add
                // into an update instead of failing with EEXIST.
                for attr in [
                    nftnl::NFTNL_SET_ELEM_TIMEOUT,
                    nftnl::NFTNL_SET_ELEM_EXPIRATION,
                ] {
                    nftnl::nftnl_set_elem_set_u64(element, attr as u16, ms);
                }
            }
        }
        Ok(())
    }
}

impl Drop for Set {
    fn drop(&mut self) {
        unsafe { nftnl::nftnl_set_free(self.0.as_ptr()) };
    }
}

struct Netlink {
    socket: Socket,
    port: u32,
}

impl Netlink {
    fn open() -> Result<Self> {
        let mut socket = Socket::new(NETLINK_NETFILTER)?;
        let port = socket.bind_auto()?.port_number();
        socket.connect(&SocketAddr::new(0, 0))?;
        let timeout = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        // SAFETY: the socket is live and timeout is a timeval as required by SO_RCVTIMEO.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self { socket, port })
    }

    fn exchange(
        &self,
        request: &[u8],
        mut acks: std::ops::Range<u32>,
        mut on_reply: impl FnMut(u16, &[u8]) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            self.socket.send(request, 0)? == request.len(),
            "short netlink send"
        );
        let mut receive = MessageBuffer::new();
        while !acks.is_empty() {
            let (len, sender) = match self
                .socket
                .recv_from(&mut &mut receive.0[..], libc::MSG_TRUNC)
            {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            ensure!(
                sender.port_number() == 0,
                "netlink reply did not come from the kernel"
            );
            ensure!(
                len != 0 && len <= receive.0.len(),
                "invalid netlink datagram length"
            );
            let mut messages = &receive.0[..len];
            while !messages.is_empty() {
                let header_len = size_of::<libc::nlmsghdr>();
                ensure!(messages.len() >= header_len, "short netlink header");
                // SAFETY: the buffer is aligned, every offset is padded and the header fits.
                let header = unsafe { &*messages.as_ptr().cast::<libc::nlmsghdr>() };
                let len = header.nlmsg_len as usize;
                let aligned_len = len.next_multiple_of(4);
                ensure!(
                    len >= header_len
                        && aligned_len <= messages.len()
                        && header.nlmsg_pid == self.port,
                    "invalid netlink message"
                );
                if header.nlmsg_type == libc::NLMSG_ERROR as u16 {
                    ensure!(len >= header_len + 4, "short netlink error");
                    let errno = i32::from_ne_bytes(messages[header_len..][..4].try_into()?);
                    // Batch framing messages can report errors even without NLM_F_ACK.
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(-errno).into());
                    }
                    ensure!(
                        Some(header.nlmsg_seq) == acks.next(),
                        "unexpected netlink ACK"
                    );
                } else {
                    ensure!(
                        header.nlmsg_seq == acks.start,
                        "unexpected netlink reply sequence"
                    );
                    on_reply(header.nlmsg_type, &messages[..len])?;
                }
                messages = &messages[aligned_len..];
            }
        }
        Ok(())
    }
}

struct Connection {
    netlink: Netlink,
}

fn require_timeout_refresh() -> Result<()> {
    let mut name = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: uname fills the struct on success and release is NUL-terminated.
    let name = unsafe {
        if libc::uname(name.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        name.assume_init()
    };
    let release = unsafe { CStr::from_ptr(name.release.as_ptr()) }.to_str()?;
    let mut version = release.split('.');
    let major = version
        .next()
        .context("missing kernel major version")?
        .parse::<u32>()?;
    let minor = version
        .next()
        .context("missing kernel minor version")?
        .parse::<u32>()?;
    ensure!(
        (major, minor) >= (6, 12),
        "refreshing nftables element timeouts requires Linux 6.12 or newer, kernel is {release}"
    );
    Ok(())
}

fn validate_set_flags(flags: u32, timeout_ms: Option<u64>) -> Result<()> {
    ensure!(
        flags & libc::NFT_SET_INTERVAL as u32 == 0,
        "interval nftables sets are unsupported"
    );
    ensure!(
        timeout_ms.is_none() || flags & libc::NFT_SET_TIMEOUT as u32 != 0,
        "target nftables set must have the timeout flag"
    );
    Ok(())
}

pub struct NftTarget {
    v4: SetName,
    v6: SetName,
    timeout_ms: Option<u64>,
    comment: bool,
    connection: Option<Connection>,
    retry_after: Option<Instant>,
}

impl NftTarget {
    pub fn new(expr: &str) -> Result<Self> {
        let (comment, expr) = match expr.strip_prefix("comment:") {
            Some(expr) => (true, expr),
            None => (false, expr),
        };
        let [timeout, v4, v6] = expr.split(':').collect::<Vec<_>>()[..] else {
            bail!("expected [comment:]timeout:family,table,set4:family,table,set6");
        };
        let nanos = duration::parse(timeout)
            .with_context(|| format!("invalid nftables timeout {timeout:?}"))?;
        let nanos = u64::try_from(nanos).context("nftables timeout must be non-negative")?;
        ensure!(
            !timeout.starts_with('-'),
            "nftables timeout must be non-negative"
        );
        // Include nonzero decimal fractions smaller than the parser's nanosecond precision.
        let positive = nanos > 0 || timeout.bytes().any(|byte| matches!(byte, b'1'..=b'9'));
        Ok(Self {
            v4: SetName::parse(v4).context("invalid IPv4 set")?,
            v6: SetName::parse(v6).context("invalid IPv6 set")?,
            timeout_ms: positive.then_some(nanos.div_ceil(1_000_000).max(1)),
            comment,
            connection: None,
            retry_after: None,
        })
    }

    fn connect(&self) -> Result<Connection> {
        if self.timeout_ms.is_some() {
            require_timeout_refresh()?;
        }
        let netlink = Netlink::open().context("opening netfilter netlink socket")?;
        for (family, set) in [("IPv4", &self.v4), ("IPv6", &self.v6)] {
            let flags = set
                .lookup(&netlink)
                .with_context(|| format!("looking up {family} set {:?}", set.name))?;
            validate_set_flags(flags, self.timeout_ms)
                .with_context(|| format!("validating {family} set {:?}", set.name))?;
        }
        Ok(Connection { netlink })
    }

    pub fn uses_comment(&self) -> bool {
        self.comment
    }

    pub fn run(&mut self, addresses: impl Iterator<Item = IpAddr>, comment: &[u8]) -> Result<()> {
        if self
            .retry_after
            .is_some_and(|deadline| Instant::now() < deadline)
        {
            return Ok(());
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for addr in addresses {
            match addr {
                IpAddr::V4(ip) => v4.push(ip.octets()),
                IpAddr::V6(ip) => v6.push(ip.octets()),
            }
        }
        v4.sort_unstable();
        v4.dedup();
        v6.sort_unstable();
        v6.dedup();
        if v4.is_empty() && v6.is_empty() {
            return Ok(());
        }

        // A failed socket may have unread ACKs. Reopen and revalidate after a cooldown.
        let result = self.commit_with_connection(&v4, &v6, comment);
        self.retry_after = result.is_err().then(|| Instant::now() + RETRY_DELAY);
        result
    }

    fn commit_with_connection(
        &mut self,
        v4: &[[u8; 4]],
        v6: &[[u8; 16]],
        comment: &[u8],
    ) -> Result<()> {
        let conn = match self.connection.take() {
            Some(conn) => conn,
            None => self.connect()?,
        };
        self.commit(&conn, v4, v6, comment)?;
        self.connection = Some(conn);
        Ok(())
    }

    fn commit(
        &self,
        conn: &Connection,
        v4: &[[u8; 4]],
        v6: &[[u8; 16]],
        comment: &[u8],
    ) -> Result<()> {
        let userdata = if self.comment {
            comment_userdata(comment)
        } else {
            Vec::new()
        };

        let mut batch = Vec::new();
        let mut buffer = MessageBuffer::new();
        let mut v4 = v4.chunks(ELEMENTS_PER_MESSAGE);
        let mut v6 = v6.chunks(ELEMENTS_PER_MESSAGE);
        // At most one bounded message per family in each datagram. Each
        // transaction is atomic; a failed later batch leaves earlier batches installed.
        loop {
            let v4 = v4.next();
            let v6 = v6.next();
            if v4.is_none() && v6.is_none() {
                return Ok(());
            }

            batch.clear();
            unsafe { nftnl::nftnl_batch_begin(buffer.0.as_mut_ptr().cast(), 1) };
            batch.extend_from_slice(buffer.message());
            let mut seq = 2;
            if let Some(keys) = v4 {
                self.v4.append_elements(
                    keys,
                    self.timeout_ms,
                    &userdata,
                    &mut batch,
                    &mut buffer,
                    seq,
                )?;
                seq += 1;
            }
            if let Some(keys) = v6 {
                self.v6.append_elements(
                    keys,
                    self.timeout_ms,
                    &userdata,
                    &mut batch,
                    &mut buffer,
                    seq,
                )?;
                seq += 1;
            }
            unsafe { nftnl::nftnl_batch_end(buffer.0.as_mut_ptr().cast(), seq) };
            batch.extend_from_slice(buffer.message());

            // Only element messages request ACKs. Older kernels do not ACK batch framing.
            conn.netlink
                .exchange(&batch, 2..seq, |_, _| {
                    bail!("unexpected reply to nftables element update")
                })
                .context("committing nftables set elements")?;
        }
    }
}

fn comment_userdata(comment: &[u8]) -> Vec<u8> {
    // libnftnl limits the C string to 128 bytes including the terminator.
    const MAX_COMMENT_BYTES: usize = 127;
    let mut userdata = vec![nftnl::NFTNL_UDATA_SET_ELEM_COMMENT as u8, 0];
    userdata.extend(
        comment
            .iter()
            .copied()
            .filter(|&byte| byte != 0)
            .take(MAX_COMMENT_BYTES),
    );
    if userdata.len() == 2 {
        return Vec::new();
    }
    userdata.push(0);
    userdata[1] = (userdata.len() - 2) as u8;
    userdata
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn sanitizes_and_bounds_comments() {
        let mut name = vec![b'a'; 200];
        name[10] = 0;
        let data = comment_userdata(&name);
        assert_eq!(data[1], 128);
        assert_eq!(data.len(), 130);
        assert_eq!(&data[2..129], &[b'a'; 127]);
        assert_eq!(data[129], 0);
        assert!(comment_userdata(b"\0").is_empty());
    }

    #[test]
    fn accepts_existing_target_syntax() {
        for expr in [
            "comment:1h30.5s:inet,geomark,geosite_cn4:inet,geomark,geosite_cn6",
            "0:ip,filter,targets:ip6,filter,targets",
        ] {
            assert!(NftTarget::new(expr).is_ok(), "{expr}");
        }
        assert!(NftTarget::new("3d:inet,geomark,v4:inet,geomark,v6").is_err());
    }

    #[test]
    fn rejects_negative_timeouts_and_rounds_positive_values_up() {
        let target =
            |duration| NftTarget::new(&format!("{duration}:inet,geomark,v4:inet,geomark,v6"));
        assert!(target("-1s").is_err());
        assert_eq!(target("0").unwrap().timeout_ms, None);
        assert_eq!(target("0.0001ns").unwrap().timeout_ms, Some(1));
        assert_eq!(target("500us").unwrap().timeout_ms, Some(1));
        assert_eq!(target("1.5ms").unwrap().timeout_ms, Some(2));
    }

    #[test]
    fn matches_go_duration_rounding_at_millisecond_boundary() {
        let expr = "0.9999999999999999ms:inet,geomark,v4:inet,geomark,v6";
        assert_eq!(NftTarget::new(expr).unwrap().timeout_ms, Some(1));
    }

    fn nft(args: &[&str]) -> String {
        let output = Command::new(std::env::var_os("NFT").unwrap_or_else(|| "nft".into()))
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "nft {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    #[test]
    #[ignore = "run in a disposable network namespace with nft and CAP_NET_ADMIN"]
    fn commits_both_families_and_recovers_from_a_rejected_batch() {
        nft(&["add table inet pdnsmos_test"]);
        nft(&["add set inet pdnsmos_test v4 { type ipv4_addr; flags timeout; timeout 2m; }"]);
        nft(&["add set inet pdnsmos_test v6 { type ipv4_addr; flags timeout; timeout 2m; }"]);
        let mut target =
            NftTarget::new("comment:1m30s:inet,pdnsmos_test,v4:inet,pdnsmos_test,v6").unwrap();
        let addresses = (1..=65)
            .map(|octet| IpAddr::from([192, 0, 2, octet]))
            .chain([
                IpAddr::from([192, 0, 2, 65]),
                "2001:db8::1".parse().unwrap(),
            ]);

        assert!(target.run(addresses.clone(), b"example.test").is_err());
        assert!(!nft(&["list set inet pdnsmos_test v4"]).contains("192.0.2.1"));
        nft(&["delete set inet pdnsmos_test v6"]);
        nft(&["add set inet pdnsmos_test v6 { type ipv6_addr; flags timeout; timeout 2m; }"]);

        target.retry_after = None;

        // An existing element close to expiry must get its full timeout back.
        nft(&["add element inet pdnsmos_test v4 { 192.0.2.1 timeout 1m30s expires 10s }"]);
        target.run(addresses.clone(), b"example.test").unwrap();
        target.run(addresses, b"example.test").unwrap();
        let v4 = nft(&["list set inet pdnsmos_test v4"]);
        assert!(v4.contains("192.0.2.1 timeout 1m30s expires 1m"), "{v4}");
        let v4 = nft(&["list set inet pdnsmos_test v4"]);
        let v6 = nft(&["list set inet pdnsmos_test v6"]);
        assert!(v4.contains("192.0.2.1 timeout 1m30s"), "{v4}");
        assert!(v4.contains("192.0.2.65 timeout 1m30s"), "{v4}");
        assert!(v6.contains("2001:db8::1 timeout 1m30s"), "{v6}");
        assert!(v4.contains("comment \"example.test\""), "{v4}");
        assert!(v6.contains("comment \"example.test\""), "{v6}");
        nft(&["delete table inet pdnsmos_test"]);
    }
}
