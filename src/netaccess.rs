//! LAN access helpers: IP rule parsing / matching and local address discovery.
//!
//! Rules are stored in settings as normalized strings. Supported forms:
//! - exact IPv4 / IPv6 address (`192.168.1.20`, `fd00::1`)
//! - CIDR (`192.168.1.0/24`, `fd00::/8`)
//! - IPv4 trailing wildcard (`192.168.1.*`, `192.168.*.*`)
//! - IPv4 range (`192.168.1.10-192.168.1.80`)
//!
//! Loopback addresses are always allowed and are never affected by the LAN
//! policy: only requests arriving from non-loopback peers are checked.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

pub const MAX_IP_RULES: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanIpMode {
    All,
    Whitelist,
    Blacklist,
}

impl LanIpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LanIpMode::All => "all",
            LanIpMode::Whitelist => "whitelist",
            LanIpMode::Blacklist => "blacklist",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "all" | "any" | "none" => Some(LanIpMode::All),
            "whitelist" | "allowlist" | "allow" => Some(LanIpMode::Whitelist),
            "blacklist" | "denylist" | "deny" => Some(LanIpMode::Blacklist),
            _ => None,
        }
    }

    pub fn from_setting(raw: Option<&str>) -> Self {
        raw.and_then(Self::parse).unwrap_or(LanIpMode::All)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpDenyReason {
    LanDisabled,
    WhitelistMiss,
    Blacklisted,
    InvalidIp,
}

impl IpDenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            IpDenyReason::LanDisabled => "lan_disabled",
            IpDenyReason::WhitelistMiss => "whitelist_miss",
            IpDenyReason::Blacklisted => "blacklisted",
            IpDenyReason::InvalidIp => "invalid_ip",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            IpDenyReason::LanDisabled => "未开启 MCP 局域网访问",
            IpDenyReason::WhitelistMiss => "来源 IP 不在局域网白名单中",
            IpDenyReason::Blacklisted => "来源 IP 已被列入局域网黑名单",
            IpDenyReason::InvalidIp => "无法识别来源 IP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpRule {
    /// Inclusive range of IPv4 addresses (stored as host-order u32).
    V4Range(u32, u32),
    V6Cidr { network: u128, prefix: u8 },
}

fn mask32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn mask128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn v4_range_from_network(network: u32, prefix: u8) -> (u32, u32) {
    let mask = mask32(prefix);
    let start = network & mask;
    let host_mask = !mask;
    (start, start | host_mask)
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:192.168.1.5`) to IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn short_token(s: &str) -> String {
    let mut out: String = s.chars().take(24).collect();
    if s.chars().count() > 24 {
        out.push('…');
    }
    out
}

/// Parse one rule token and return `(matcher, canonical display text)`.
pub fn parse_rule(raw: &str) -> Result<(IpRule, String), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("规则为空".into());
    }
    if let Some((a, b)) = s.split_once('-') {
        let start: Ipv4Addr = a
            .trim()
            .parse()
            .map_err(|_| "IP 区间格式应为 起始IP-结束IP（IPv4）".to_string())?;
        let end: Ipv4Addr = b
            .trim()
            .parse()
            .map_err(|_| "IP 区间格式应为 起始IP-结束IP（IPv4）".to_string())?;
        let (su, eu) = (u32::from(start), u32::from(end));
        if su > eu {
            return Err("区间起始地址不能大于结束地址".into());
        }
        return Ok((IpRule::V4Range(su, eu), format!("{start}-{end}")));
    }
    if s.contains('*') {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 4 {
            return Err("通配符规则应为 IPv4，例如 192.168.1.* 或 192.168.*.*".into());
        }
        let mut fixed = [0u8; 4];
        let mut seen_star = false;
        let mut fixed_count = 0usize;
        for (i, part) in parts.iter().enumerate() {
            if *part == "*" {
                seen_star = true;
                continue;
            }
            if seen_star {
                return Err("通配符 * 只能出现在末尾".into());
            }
            if part.is_empty() {
                return Err("通配符规则格式无效".into());
            }
            let v: u8 = part
                .parse()
                .map_err(|_| format!("无效的 IPv4 段：{}", short_token(part)))?;
            fixed[i] = v;
            fixed_count += 1;
        }
        if fixed_count == 0 {
            return Err("通配符规则不能全部为 *".into());
        }
        let prefix = (fixed_count * 8) as u8;
        let network = u32::from(Ipv4Addr::new(fixed[0], fixed[1], fixed[2], fixed[3]));
        let (start, end) = v4_range_from_network(network, prefix);
        return Ok((
            IpRule::V4Range(start, end),
            format!("{}/{}", Ipv4Addr::from(start), prefix),
        ));
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let raw_ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("无效的 IP 地址：{}", short_token(ip_part)))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| "CIDR 前缀长度必须是数字".to_string())?;
        match canonical_ip(raw_ip) {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err("IPv4 前缀长度必须在 0-32 之间".into());
                }
                let (start, end) = v4_range_from_network(u32::from(v4), prefix);
                let display = if prefix == 32 {
                    Ipv4Addr::from(start).to_string()
                } else {
                    format!("{}/{}", Ipv4Addr::from(start), prefix)
                };
                return Ok((IpRule::V4Range(start, end), display));
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err("IPv6 前缀长度必须在 0-128 之间".into());
                }
                let network = u128::from(v6) & mask128(prefix);
                let display = if prefix == 128 {
                    Ipv6Addr::from(network).to_string()
                } else {
                    format!("{}/{}", Ipv6Addr::from(network), prefix)
                };
                return Ok((IpRule::V6Cidr { network, prefix }, display));
            }
        }
    }
    let ip: IpAddr = s
        .parse()
        .map_err(|_| "应为 IP 地址、CIDR、通配符（192.168.1.*）或区间（起始IP-结束IP）".to_string())?;
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let u = u32::from(v4);
            Ok((IpRule::V4Range(u, u), v4.to_string()))
        }
        IpAddr::V6(v6) => Ok((
            IpRule::V6Cidr {
                network: u128::from(v6),
                prefix: 128,
            },
            v6.to_string(),
        )),
    }
}

/// Validate and normalize a list of text lines / tokens. Empty lines and
/// `#` comments are ignored; duplicates are dropped.
pub fn normalize_rule_list(raw_lines: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<IpRule> = Vec::new();
    for (idx, raw) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        if raw.len() > 4096 {
            return Err(format!("第 {line_no} 行过长"));
        }
        let line = raw.split('#').next().unwrap_or("");
        for token in line.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token.len() > 64 {
                return Err(format!(
                    "第 {line_no} 行规则「{}」过长",
                    short_token(token)
                ));
            }
            let (rule, display) =
                parse_rule(token).map_err(|e| format!("第 {line_no} 行「{token}」：{e}"))?;
            if seen.contains(&rule) {
                continue;
            }
            if out.len() >= MAX_IP_RULES {
                return Err(format!("每条名单最多支持 {MAX_IP_RULES} 条规则"));
            }
            seen.push(rule);
            out.push(display);
        }
    }
    Ok(out)
}

pub fn rule_matches(rule: &IpRule, ip: IpAddr) -> bool {
    match (rule, canonical_ip(ip)) {
        (IpRule::V4Range(start, end), IpAddr::V4(v4)) => {
            let u = u32::from(v4);
            *start <= u && u <= *end
        }
        (IpRule::V6Cidr { network, prefix }, IpAddr::V6(v6)) => {
            let mask = mask128(*prefix);
            (u128::from(v6) & mask) == (*network & mask)
        }
        _ => false,
    }
}

pub fn ip_in_rules(rules: &[String], ip: IpAddr) -> bool {
    rules.iter().any(|raw| {
        parse_rule(raw)
            .map(|(rule, _)| rule_matches(&rule, ip))
            .unwrap_or(false)
    })
}

/// Evaluate the LAN IP policy for a non-loopback peer. Loopback is always
/// allowed so local clients never lose access when a whitelist is configured.
pub fn check_ip_policy(
    mode: LanIpMode,
    whitelist: &[String],
    blacklist: &[String],
    ip: IpAddr,
) -> Result<(), IpDenyReason> {
    let ip = canonical_ip(ip);
    if ip.is_loopback() {
        return Ok(());
    }
    if ip_in_rules(blacklist, ip) {
        return Err(IpDenyReason::Blacklisted);
    }
    match mode {
        LanIpMode::All | LanIpMode::Blacklist => Ok(()),
        LanIpMode::Whitelist => {
            if ip_in_rules(whitelist, ip) {
                Ok(())
            } else {
                Err(IpDenyReason::WhitelistMiss)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAddress {
    pub interface: String,
    pub ip: Ipv4Addr,
    pub private: bool,
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_private() || ip.is_link_local() {
        return true;
    }
    // Carrier-grade NAT shared address space (100.64.0.0/10).
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// List non-loopback IPv4 addresses assigned to local interfaces, private LAN
/// addresses first. Falls back to the outbound-route source address when the
/// interface enumeration returns nothing.
pub fn local_ipv4_addresses() -> Vec<LocalAddress> {
    let mut out: Vec<LocalAddress> = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                let ip = v4.ip;
                if ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                {
                    continue;
                }
                if out.iter().any(|x| x.ip == ip) {
                    continue;
                }
                out.push(LocalAddress {
                    interface: iface.name,
                    ip,
                    private: is_private_ipv4(ip),
                });
            }
        }
    }
    if out.is_empty() {
        if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            let routed = sock
                .connect((Ipv4Addr::new(192, 168, 0, 1), 80))
                .or_else(|_| sock.connect((Ipv4Addr::new(8, 8, 8, 8), 80)));
            if routed.is_ok() {
                if let Ok(SocketAddr::V4(addr)) = sock.local_addr() {
                    let ip = *addr.ip();
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        out.push(LocalAddress {
                            interface: "default".into(),
                            ip,
                            private: is_private_ipv4(ip),
                        });
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| {
        b.private
            .cmp(&a.private)
            .then_with(|| a.interface.cmp(&b.interface))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_exact_cidr_wildcard_range_and_ipv6() {
        let (r, d) = parse_rule("192.168.1.20").unwrap();
        assert_eq!(d, "192.168.1.20");
        assert!(rule_matches(&r, "192.168.1.20".parse().unwrap()));
        assert!(!rule_matches(&r, "192.168.1.21".parse().unwrap()));

        let (r, d) = parse_rule("192.168.1.77/24").unwrap();
        assert_eq!(d, "192.168.1.0/24");
        assert!(rule_matches(&r, "192.168.1.1".parse().unwrap()));
        assert!(rule_matches(&r, "192.168.1.254".parse().unwrap()));
        assert!(!rule_matches(&r, "192.168.2.1".parse().unwrap()));

        let (r, d) = parse_rule("192.168.*.*").unwrap();
        assert_eq!(d, "192.168.0.0/16");
        assert!(rule_matches(&r, "192.168.55.9".parse().unwrap()));
        assert!(!rule_matches(&r, "192.169.0.1".parse().unwrap()));

        let (r, d) = parse_rule("192.168.1.*").unwrap();
        assert_eq!(d, "192.168.1.0/24");
        assert!(rule_matches(&r, "192.168.1.5".parse().unwrap()));

        let (r, d) = parse_rule("192.168.1.10-192.168.1.20").unwrap();
        assert_eq!(d, "192.168.1.10-192.168.1.20");
        assert!(rule_matches(&r, "192.168.1.10".parse().unwrap()));
        assert!(rule_matches(&r, "192.168.1.20".parse().unwrap()));
        assert!(!rule_matches(&r, "192.168.1.21".parse().unwrap()));

        let (r, d) = parse_rule("FD00::1").unwrap();
        assert_eq!(d, "fd00::1");
        assert!(rule_matches(&r, "fd00::1".parse().unwrap()));
        let (r, d) = parse_rule("fd00::/8").unwrap();
        assert_eq!(d, "fd00::/8");
        assert!(rule_matches(&r, "fd12:3456::1".parse().unwrap()));
        assert!(!rule_matches(&r, "fe80::1".parse().unwrap()));

        // IPv4-mapped IPv6 matches IPv4 rules.
        let (r, _) = parse_rule("10.0.0.0/8").unwrap();
        assert!(rule_matches(&r, "::ffff:10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn rejects_invalid_rules() {
        for bad in [
            "not-an-ip",
            "999.1.1.1",
            "192.168.1.*.5",
            "192.168.1.10-192.168.1.5",
            "192.168.1.0/33",
            "fd00::/129",
            "*.*.*.*",
            "192.168.1",
        ] {
            assert!(parse_rule(bad).is_err(), "expected invalid: {bad}");
        }
    }

    #[test]
    fn normalizes_lists_and_dedupes() {
        let raw = lines(&[
            " 192.168.1.10 , 192.168.1.0/24 # comment",
            "192.168.1.10",
            "192.168.1.*",
            "",
            "10.0.0.1-10.0.0.5 192.168.*.*",
        ]);
        let out = normalize_rule_list(&raw).unwrap();
        assert_eq!(
            out,
            vec![
                "192.168.1.10".to_string(),
                "192.168.1.0/24".to_string(),
                "10.0.0.1-10.0.0.5".to_string(),
                "192.168.0.0/16".to_string(),
            ]
        );
        let bad = lines(&["192.168.1.1", "bad ip"]);
        let err = normalize_rule_list(&bad).unwrap_err();
        assert!(err.contains("第 2 行"), "{err}");
    }

    #[test]
    fn policy_whitelist_blacklist_and_loopback_override() {
        let wl = vec!["192.168.1.0/24".to_string()];
        let bl = vec!["192.168.1.50".to_string()];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        // Loopback is always allowed regardless of policy.
        assert_eq!(
            check_ip_policy(LanIpMode::Whitelist, &wl, &bl, ip("127.0.0.1")),
            Ok(())
        );
        assert_eq!(
            check_ip_policy(LanIpMode::Whitelist, &wl, &bl, ip("::1")),
            Ok(())
        );

        assert_eq!(
            check_ip_policy(LanIpMode::All, &wl, &bl, ip("192.168.1.50")),
            Err(IpDenyReason::Blacklisted)
        );
        assert_eq!(
            check_ip_policy(LanIpMode::All, &wl, &bl, ip("192.168.1.51")),
            Ok(())
        );
        assert_eq!(
            check_ip_policy(LanIpMode::Whitelist, &wl, &bl, ip("192.168.1.51")),
            Ok(())
        );
        assert_eq!(
            check_ip_policy(LanIpMode::Whitelist, &wl, &bl, ip("192.168.2.5")),
            Err(IpDenyReason::WhitelistMiss)
        );
        // Blacklist wins even when the address is also whitelisted.
        assert_eq!(
            check_ip_policy(LanIpMode::Whitelist, &wl, &bl, ip("192.168.1.50")),
            Err(IpDenyReason::Blacklisted)
        );
        assert_eq!(
            check_ip_policy(LanIpMode::Blacklist, &wl, &bl, ip("10.0.0.9")),
            Ok(())
        );
    }
}
