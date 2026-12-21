//! macOS hardware-port classification, metered/constrained cost flags, and
//! operational link status enrichment via `networksetup` and `ifconfig`.
//!
//! The parsers are compiled on all platforms so their unit tests run in
//! cross-platform CI. Only the subprocess query helpers are gated on
//! `target_os = "macos"`.

use std::collections::BTreeMap;

use crate::interface::InterfaceKind;

/// Parsed classification hint from `networksetup -listallhardwareports`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct MacosPortInfo {
    pub(crate) kind: InterfaceKind,
    pub(crate) likely_metered: bool,
}

/// Parsed dynamic flags and link status from `ifconfig -a`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub(crate) struct MacosIfconfigInfo {
    pub(crate) expensive: bool,
    pub(crate) constrained: bool,
    pub(crate) active: Option<bool>,
}

/// Parses `networksetup -listallhardwareports` stdout into a map keyed by OS
/// device name (e.g., `"en0"`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_macos_hardware_ports(output: &str) -> BTreeMap<String, MacosPortInfo> {
    let mut map = BTreeMap::new();
    let mut current_port: Option<&str> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(port) = line.strip_prefix("Hardware Port:") {
            current_port = Some(port.trim());
        } else if let Some(device) = line.strip_prefix("Device:") {
            let dev = device.trim();
            if !dev.is_empty()
                && let Some(port_name) = current_port.take()
            {
                map.insert(dev.to_owned(), classify_hardware_port(port_name));
            }
        }
    }

    map
}

/// Parses `ifconfig -a` stdout into a map keyed by OS interface name.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_macos_ifconfig(output: &str) -> BTreeMap<String, MacosIfconfigInfo> {
    let mut map: BTreeMap<String, MacosIfconfigInfo> = BTreeMap::new();
    let mut current_name: Option<String> = None;

    for raw_line in output.lines() {
        if !raw_line.starts_with(char::is_whitespace)
            && let Some((name, rest)) = raw_line.split_once(':')
            && rest.contains("flags=")
        {
            let trimmed_name = name.trim();
            if !trimmed_name.is_empty() {
                let mut info = MacosIfconfigInfo::default();
                for token in rest.split_whitespace() {
                    let lower = token.to_ascii_lowercase();
                    if lower == "expensive" {
                        info.expensive = true;
                    } else if lower == "constrained" {
                        info.constrained = true;
                    }
                }
                map.insert(trimmed_name.to_owned(), info);
                current_name = Some(trimmed_name.to_owned());
            }
            continue;
        }

        if let Some(name) = current_name.as_deref()
            && let Some(info) = map.get_mut(name)
        {
            let trimmed = raw_line.trim();
            if trimmed == "status: active" {
                info.active = Some(true);
            } else if trimmed == "status: inactive" {
                info.active = Some(false);
            }
        }
    }

    map
}

#[cfg(target_os = "macos")]
pub(crate) fn query_macos_hardware_ports() -> BTreeMap<String, MacosPortInfo> {
    let Ok(output) = std::process::Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
    else {
        return BTreeMap::new();
    };
    if !output.status.success() {
        return BTreeMap::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_macos_hardware_ports(&text)
}

#[cfg(target_os = "macos")]
pub(crate) fn query_macos_ifconfig() -> BTreeMap<String, MacosIfconfigInfo> {
    let Ok(output) = std::process::Command::new("ifconfig").arg("-a").output() else {
        return BTreeMap::new();
    };
    if !output.status.success() {
        return BTreeMap::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_macos_ifconfig(&text)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn classify_hardware_port(port_name: &str) -> MacosPortInfo {
    let lower = port_name.to_ascii_lowercase();
    if lower.contains("wi-fi") || lower.contains("airport") {
        MacosPortInfo {
            kind: InterfaceKind::Wifi,
            likely_metered: false,
        }
    } else if lower.contains("cellular") || lower.contains("wwan") {
        MacosPortInfo {
            kind: InterfaceKind::Cellular,
            likely_metered: true,
        }
    } else if lower.contains("iphone") || lower.contains("ipad") || lower.contains("hotspot") {
        MacosPortInfo {
            kind: InterfaceKind::Usb,
            likely_metered: true,
        }
    } else if lower.contains("usb") || lower.contains("rndis") || lower.contains("android") {
        MacosPortInfo {
            kind: InterfaceKind::Usb,
            likely_metered: false,
        }
    } else if lower.contains("bluetooth") || lower.contains("tether") {
        MacosPortInfo {
            kind: InterfaceKind::Other,
            likely_metered: true,
        }
    } else if lower.contains("ethernet")
        || lower.contains("thunderbolt")
        || lower.contains("lan")
        || lower.contains("bridge")
    {
        MacosPortInfo {
            kind: InterfaceKind::Ethernet,
            likely_metered: false,
        }
    } else {
        MacosPortInfo {
            kind: InterfaceKind::Other,
            likely_metered: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_macos_hardware_ports_fixture() {
        let fixture = "\
Hardware Port: Ethernet Adapter (en3)
Device: en3
Ethernet Address: 7e:67:78:92:f7:75

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 2c:ca:16:3d:79:bc

Hardware Port: iPhone USB
Device: en5
Ethernet Address: 02:11:22:33:44:55

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 36:ec:9f:80:78:c0

Hardware Port: Cellular Modem
Device: pdp_ip0

Hardware Port: Bluetooth PAN
Device: en6
";
        let ports = parse_macos_hardware_ports(fixture);
        assert_eq!(
            ports.get("en0"),
            Some(&MacosPortInfo {
                kind: InterfaceKind::Wifi,
                likely_metered: false,
            })
        );
        assert_eq!(
            ports.get("en3"),
            Some(&MacosPortInfo {
                kind: InterfaceKind::Ethernet,
                likely_metered: false,
            })
        );
        assert_eq!(
            ports.get("en5"),
            Some(&MacosPortInfo {
                kind: InterfaceKind::Usb,
                likely_metered: true,
            })
        );
        assert_eq!(
            ports.get("bridge0"),
            Some(&MacosPortInfo {
                kind: InterfaceKind::Ethernet,
                likely_metered: false,
            })
        );
        assert_eq!(
            ports.get("pdp_ip0"),
            Some(&MacosPortInfo {
                kind: InterfaceKind::Cellular,
                likely_metered: true,
            })
        );
        assert_eq!(
            ports.get("en6"),
            Some(&MacosPortInfo {
                kind: InterfaceKind::Other,
                likely_metered: true,
            })
        );
    }

    #[test]
    fn parses_real_macos_ifconfig_flags_and_status() {
        let fixture = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 constrained
\tinet 192.168.31.97 netmask 0xffffff00 broadcast 192.168.31.255
\tstatus: active
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 expensive
\tstatus: active
en3: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tstatus: inactive
";
        let info = parse_macos_ifconfig(fixture);
        assert_eq!(
            info.get("lo0"),
            Some(&MacosIfconfigInfo {
                expensive: false,
                constrained: false,
                active: None,
            })
        );
        assert_eq!(
            info.get("en0"),
            Some(&MacosIfconfigInfo {
                expensive: false,
                constrained: true,
                active: Some(true),
            })
        );
        assert_eq!(
            info.get("en5"),
            Some(&MacosIfconfigInfo {
                expensive: true,
                constrained: false,
                active: Some(true),
            })
        );
        assert_eq!(
            info.get("en3"),
            Some(&MacosIfconfigInfo {
                expensive: false,
                constrained: false,
                active: Some(false),
            })
        );
    }
}
