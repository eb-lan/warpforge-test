use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde::{Deserialize, Deserializer, Serialize};

pub fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Obfuscation {
    pub version: String,
    pub profile: String,
    pub jc: i32,
    pub jmin: i32,
    pub jmax: i32,
    pub s1: i32,
    pub s2: i32,
    pub s3: i32,
    pub s4: i32,
    pub emit_s3_s4: bool,
    pub h1: i32,
    pub h2: i32,
    pub h3: i32,
    pub h4: i32,
    pub i1: String,
    #[serde(default)]
    pub i2: String,
    pub awg30: bool,
    #[serde(default)]
    pub content_padding_addition: String,
    #[serde(default)]
    pub rekey_after_time: String,
    #[serde(default)]
    pub rekey_timeout: String,
    #[serde(default)]
    pub reject_after_time: String,
    #[serde(default)]
    pub keepalive_timeout: String,
    #[serde(default)]
    pub max_handshake_attempts: String,
    pub awg31: bool,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

impl Default for Obfuscation {
    fn default() -> Self {
        Self {
            version: "2.0".into(),
            profile: "quic".into(),
            jc: 6,
            jmin: 10,
            jmax: 50,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            emit_s3_s4: true,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
            i1: String::new(),
            i2: String::new(),
            awg30: false,
            content_padding_addition: String::new(),
            rekey_after_time: String::new(),
            rekey_timeout: String::new(),
            reject_after_time: String::new(),
            keepalive_timeout: String::new(),
            max_handshake_attempts: String::new(),
            awg31: false,
            random_trailers: false,
            disable_cookies: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenderOptions {
    pub endpoint: String,
    pub dns: Vec<String>,
    pub ipv6: bool,
    pub mtu: i32,
    pub keepalive: i32,
    pub allowed_ips: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub key: String,
    pub label: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub host: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub static_ips: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub standard: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub note: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EnvInfo {
    #[serde(default, deserialize_with = "de_null_default")]
    pub active_vpn: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub can_bypass_mark: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub providers: Vec<ProviderInfo>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EndpointResult {
    pub endpoint: String,
    pub colo: String,
    pub loc: String,
    pub exit_ip: String,
    pub rtt_ms: i64,
    pub loss: f64,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize)]
pub struct ServiceResult {
    pub key: String,
    pub label: String,
    pub category: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub healthy_ips: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub dead_ips: Vec<String>,
    pub total_nodes: usize,
    pub web_ms: i64,
    pub https_ms: i64,
    pub stab_ok: usize,
    pub stab_total: usize,
    #[serde(default, deserialize_with = "de_null_default")]
    pub exit: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmokeMeta {
    pub exit_ip: String,
    pub colo: String,
    pub loc: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmokeCheck {
    pub target: String,
    pub resolved: String,
    pub code: i32,
    pub rtt_ms: i64,
    #[serde(default)]
    pub err: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmokeResponse {
    pub meta: SmokeMeta,
    #[serde(default, deserialize_with = "de_null_default")]
    pub checks: Vec<SmokeCheck>,
}

#[derive(Deserialize)]
struct ApiErr {
    error: String,
}

pub fn find_backend_bin() -> PathBuf {
    let bin_name = if cfg!(windows) { "warpforge.exe" } else { "warpforge" };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.exists() {
                return sibling;
            }
            if let Some(parent) = dir.parent() {
                let up1 = parent.join(bin_name);
                if up1.exists() {
                    return up1;
                }
                if let Some(p2) = parent.parent() {
                    let up2 = p2.join(bin_name);
                    if up2.exists() {
                        return up2;
                    }
                    if let Some(p3) = p2.parent() {
                        let up3 = p3.join(bin_name);
                        if up3.exists() {
                            return up3;
                        }
                    }
                }
            }
        }
    }

    let local = PathBuf::from(format!("./{bin_name}"));
    if local.exists() {
        return local;
    }
    let parent = PathBuf::from(format!("../{bin_name}"));
    if parent.exists() {
        return parent;
    }
    PathBuf::from(bin_name)
}

pub fn call_api<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    subcmd: &str,
    lang: &str,
    req: Option<&Req>,
) -> Result<Resp, String> {
    let bin = find_backend_bin();
    let mut cmd = Command::new(&bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.args(["api", subcmd])
        .env("WARPFORGE_LANG", lang)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch {}: {e}", bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Some(body) = req {
            let payload = serde_json::to_vec(body).map_err(|e| e.to_string())?;
            stdin.write_all(&payload).map_err(|e| e.to_string())?;
        }
    }

    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() {
        if let Ok(err_obj) = serde_json::from_str::<ApiErr>(&stdout) {
            return Err(err_obj.error);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if !stdout.is_empty() { stdout } else { stderr });
    }

    serde_json::from_str::<Resp>(&stdout)
        .map_err(|e| format!("JSON parse error ({subcmd}): {e}\n{stdout}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_info_tolerates_null_slices() {
        let raw = r#"{
            "active_vpn": null,
            "can_bypass_mark": false,
            "providers": [
                {"key": "geohide", "label": "Geohide DNS", "static_ips": ["5.175.161.3"], "standard": false},
                {"key": "wlrus", "label": "dns.wlrus.cfd", "host": "dns.wlrus.cfd"}
            ]
        }"#;
        let info: EnvInfo = serde_json::from_str(raw).expect("EnvInfo must parse with null active_vpn");
        assert!(info.active_vpn.is_empty());
        assert_eq!(info.providers.len(), 2);
        assert_eq!(info.providers[0].static_ips, vec!["5.175.161.3"]);
        assert!(info.providers[1].static_ips.is_empty());
        assert!(!info.providers[1].standard);
    }

    #[test]
    fn service_result_tolerates_null_slices() {
        let raw = r#"{
            "key": "geohide",
            "label": "Geohide DNS",
            "category": "SmartDNS [IPv4-clean]",
            "healthy_ips": null,
            "dead_ips": null,
            "total_nodes": 0,
            "web_ms": 0,
            "https_ms": 0,
            "stab_ok": 0,
            "stab_total": 0,
            "exit": null,
            "tags": null
        }"#;
        let svc: ServiceResult = serde_json::from_str(raw).expect("ServiceResult must parse null fields");
        assert!(svc.healthy_ips.is_empty());
        assert!(svc.dead_ips.is_empty());
        assert!(svc.tags.is_empty());
    }
}
