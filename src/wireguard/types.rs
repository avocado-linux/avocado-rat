use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// WireGuard interface configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct Interface {
    /// Interface name (e.g. "avocado0")
    pub id: String,
    /// Local IP address with CIDR (e.g. "10.0.0.1/24")
    pub address: String,
    /// Listen port (0 = random)
    #[serde(default)]
    pub listen_port: u16,
    /// Routing table ("auto", "off", or a number)
    #[serde(default = "default_table")]
    pub table: String,
    /// Private key (base64)
    pub private_key: String,
    /// DNS servers (optional)
    #[serde(default)]
    pub dns: Vec<String>,
}

/// WireGuard peer configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct Peer {
    /// Allowed IPs (e.g. ["0.0.0.0/0"])
    pub allowed_ips: Vec<String>,
    /// Remote endpoint hostname/IP
    pub endpoint: String,
    /// Remote endpoint port
    pub endpoint_port: u16,
    /// Peer's public key (base64)
    pub public_key: String,
    /// Preshared key (optional, base64 of 32 bytes). Mixed into the handshake as
    /// a symmetric secret, so a recorded session stays confidential even if
    /// X25519 is later broken. Absent or null = no PSK.
    #[serde(default)]
    pub preshared_key: Option<String>,
    /// Persistent keepalive interval in seconds (0 = disabled)
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: u16,
}

// Debug is written by hand so keys never reach a log line.
impl std::fmt::Debug for Interface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interface")
            .field("id", &self.id)
            .field("address", &self.address)
            .field("listen_port", &self.listen_port)
            .field("table", &self.table)
            .field("private_key", &"<redacted>")
            .field("dns", &self.dns)
            .finish()
    }
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("allowed_ips", &self.allowed_ips)
            .field("endpoint", &self.endpoint)
            .field("endpoint_port", &self.endpoint_port)
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

impl Interface {
    /// Check fields that are written verbatim into the wg-quick config (which
    /// wg-quick runs as root) or used as a path. Errors never echo a value.
    pub fn validate(&self) -> Result<()> {
        if !is_iface_name(&self.id) {
            bail!("interface id must be 1-15 chars of [A-Za-z0-9_=+.-]");
        }
        if !is_wg_key(&self.private_key) {
            bail!("private_key must be a base64-encoded 32-byte key");
        }
        check_line("address", &self.address)?;
        check_line("table", &self.table)?;
        for d in &self.dns {
            check_line("dns", d)?;
        }
        Ok(())
    }
}

impl Peer {
    /// Check fields that are written verbatim into the wg-quick config (which
    /// wg-quick runs as root). Errors never echo a value.
    pub fn validate(&self) -> Result<()> {
        if !is_wg_key(&self.public_key) {
            bail!("public_key must be a base64-encoded 32-byte key");
        }
        if let Some(psk) = self.preshared_key.as_deref() {
            // An all-zero PSK is WireGuard's "no PSK": refuse it rather than
            // silently run without the protection the caller asked for.
            if !is_wg_key(psk) || psk.bytes().take(43).all(|c| c == b'A') {
                bail!("preshared_key must be a base64-encoded 32-byte key");
            }
        }
        check_line("endpoint", &self.endpoint)?;
        for ip in &self.allowed_ips {
            check_line("allowed_ips", ip)?;
        }
        Ok(())
    }
}

/// Reject characters that would start a new config line or a comment.
fn check_line(field: &str, v: &str) -> Result<()> {
    if v.contains(['\n', '\r', '#']) {
        bail!("{field} contains a newline or '#'");
    }
    Ok(())
}

/// Linux interface name, as wg-quick requires: 1-15 of [A-Za-z0-9_=+.-].
/// Also keeps the derived conf path inside the conf dir.
fn is_iface_name(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_=+.-".contains(&c))
        && s != "."
        && s != ".."
}

/// True if `s` is the standard base64 encoding of exactly 32 bytes, the form
/// `wg genpsk` / `wg genkey` print: 43 alphabet chars then one '='. The last
/// char carries 4 data bits, so its low 2 bits must be zero.
fn is_wg_key(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return false;
    }
    let is_b64 = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    b[..43].iter().all(|&c| is_b64(c)) && b"AEIMQUYcgkosw048".contains(&b[42])
}

/// Packet statistics from sysfs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PacketStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
}

fn default_table() -> String {
    "auto".to_string()
}

fn default_keepalive() -> u16 {
    25
}

#[cfg(test)]
mod tests {
    use super::*;

    // `wg genpsk` output.
    const PSK: &str = "jP8GoV6pR6m2tIM5VwBvEZ2Cj8EGr3Tpz4kH6Q9NJ1g=";

    fn peer(psk: Option<&str>) -> Peer {
        Peer {
            allowed_ips: vec!["10.0.0.0/24".to_string()],
            endpoint: "1.2.3.4".to_string(),
            endpoint_port: 51820,
            public_key: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=".to_string(),
            preshared_key: psk.map(str::to_string),
            persistent_keepalive: 25,
        }
    }

    #[test]
    fn wg_key_format() {
        assert!(is_wg_key(PSK));
        assert!(is_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!(!is_wg_key(""));
        assert!(!is_wg_key("AABBCC=="));
        // 33 bytes / trailing bits set / not padded / bad chars / injection
        assert!(!is_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!is_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB="));
        assert!(!is_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!(!is_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-_="));
        assert!(!is_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nA="));
        assert!(!is_wg_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nA="));
    }

    #[test]
    fn peer_without_psk_is_valid() {
        assert!(peer(None).validate().is_ok());
    }

    #[test]
    fn peer_with_valid_psk_is_valid() {
        assert!(peer(Some(PSK)).validate().is_ok());
    }

    #[test]
    fn peer_with_bad_psk_is_rejected_without_echoing_it() {
        let bad = "not-a-key\nPostUp = touch /tmp/pwned";
        let err = peer(Some(bad)).validate().unwrap_err().to_string();
        assert!(!err.contains("not-a-key"));
        assert!(peer(Some("")).validate().is_err());
        let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(peer(Some(zero)).validate().is_err());
    }

    #[test]
    fn peer_rejects_config_injection() {
        let mut p = peer(None);
        p.endpoint = "1.2.3.4\n[Interface]\nPreUp = id".to_string();
        assert!(p.validate().is_err());
        let mut p = peer(None);
        p.allowed_ips.push("10.0.0.0/8 # x".to_string());
        assert!(p.validate().is_err());
        let mut p = peer(None);
        p.public_key = "PUB=".to_string();
        assert!(p.validate().is_err());
    }

    #[test]
    fn interface_validation() {
        let ok = Interface {
            id: "avocado0".to_string(),
            address: "10.0.0.1/24".to_string(),
            listen_port: 0,
            table: "auto".to_string(),
            private_key: PSK.to_string(),
            dns: vec!["1.1.1.1".to_string()],
        };
        assert!(ok.validate().is_ok());
        for id in ["", "..", "../etc/x", "a/b", "sixteen-chars-xx", "a b"] {
            let mut i = ok.clone();
            i.id = id.to_string();
            assert!(i.validate().is_err(), "{id:?}");
        }
        let mut i = ok.clone();
        i.address = "10.0.0.1/24\nPostUp = id".to_string();
        assert!(i.validate().is_err());
        let mut i = ok.clone();
        i.dns = vec!["1.1.1.1\r".to_string()];
        assert!(i.validate().is_err());
        let mut i = ok;
        i.private_key = "KEY=".to_string();
        let err = i.validate().unwrap_err().to_string();
        assert!(!err.contains("KEY="));
    }

    #[test]
    fn psk_is_optional_in_json() {
        let base = serde_json::json!({
            "allowed_ips": ["10.0.0.0/24"],
            "endpoint": "1.2.3.4",
            "endpoint_port": 51820,
            "public_key": "PUB=",
        });
        let p: Peer = serde_json::from_value(base.clone()).unwrap();
        assert!(p.preshared_key.is_none());

        let mut with_null = base.clone();
        with_null["preshared_key"] = serde_json::Value::Null;
        let p: Peer = serde_json::from_value(with_null).unwrap();
        assert!(p.preshared_key.is_none());

        let mut with_psk = base;
        with_psk["preshared_key"] = PSK.into();
        let p: Peer = serde_json::from_value(with_psk).unwrap();
        assert_eq!(p.preshared_key.as_deref(), Some(PSK));
    }

    #[test]
    fn debug_redacts_keys() {
        let p = peer(Some(PSK));
        let s = format!("{p:?}");
        assert!(!s.contains(PSK));
        assert!(s.contains("<redacted>"));

        let iface = Interface {
            id: "avocado0".to_string(),
            address: "10.0.0.1/24".to_string(),
            listen_port: 0,
            table: "auto".to_string(),
            private_key: PSK.to_string(),
            dns: vec![],
        };
        assert!(!format!("{iface:?}").contains(PSK));
    }
}
