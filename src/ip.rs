use std::{io::BufRead, net::IpAddr, str::FromStr};

use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;

pub struct IpMatcher {
    table: IpNetworkTable<()>,
}
impl IpMatcher {
    pub fn from_reader(reader: impl BufRead) -> Result<Self, anyhow::Error> {
        let mut table = IpNetworkTable::new();
        for line in reader.lines() {
            let line = line?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (addr, prefix) = match line.split_once('/') {
                Some((addr, prefix)) => (IpAddr::from_str(addr)?, prefix.parse::<u8>()?),
                None => {
                    let addr = IpAddr::from_str(line)?;
                    let prefix = if addr.is_ipv4() { 32 } else { 128 };
                    (addr, prefix)
                }
            };
            let ip = IpNetwork::new_truncate(addr, prefix)?;
            table.insert(ip, ());
        }
        Ok(Self { table })
    }
    pub fn matches(&self, ip: IpAddr) -> bool {
        self.table.longest_match(ip).is_some()
            || match ip {
                IpAddr::V6(ip) => ip
                    .to_ipv4_mapped()
                    .is_some_and(|ip| self.table.longest_match(IpAddr::V4(ip)).is_some()),
                IpAddr::V4(_) => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::IpMatcher;
    use std::{io::Cursor, net::IpAddr, str::FromStr};

    #[test]
    fn accepts_blank_comments_whitespace_bare_ips_and_host_bits() {
        let matcher = IpMatcher::from_reader(Cursor::new(
            "\n # comment \n 192.0.2.7 \n 198.51.100.37/24 \n 2001:db8::7/64\n",
        ))
        .unwrap();
        for address in ["192.0.2.7", "198.51.100.200", "2001:db8::abcd"] {
            assert!(
                matcher.matches(IpAddr::from_str(address).unwrap()),
                "{address}"
            );
        }
        assert!(!matcher.matches(IpAddr::from_str("192.0.2.8").unwrap()));
    }

    #[test]
    fn mapped_ipv6_uses_ipv4_rules_and_keeps_native_ipv6_rules() {
        let matcher = IpMatcher::from_reader(Cursor::new("192.0.2.0/24\n2001:db8::/32\n")).unwrap();
        assert!(matcher.matches(IpAddr::from_str("::ffff:192.0.2.8").unwrap()));
        assert!(!matcher.matches(IpAddr::from_str("::ffff:198.51.100.8").unwrap()));
        assert!(matcher.matches(IpAddr::from_str("2001:db8::1").unwrap()));
    }
}
