use std::net::IpAddr;

use crate::backend::{Obfuscation, ProviderInfo, SmokeCheck};
use crate::i18n::{tr, Lang};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RightTab {
    Endpoints,
    Dns,
    Smoke,
    Preview,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SmokeTone {
    Ok,
    Warn,
    Error,
}

pub fn smoke_status_label(check: &SmokeCheck, lang: Lang) -> (String, SmokeTone) {
    let is_timeout = {
        let lower = check.err.to_lowercase();
        lower.contains("timeout")
            || lower.contains("timed out")
            || lower.contains("deadline exceeded")
    };
    match check.status.as_str() {
        "ok" => (format!("OK ({})", check.code), SmokeTone::Ok),
        "redirect" => (
            format!("{} ({})", tr(lang, "Редирект", "Redirect"), check.code),
            SmokeTone::Warn,
        ),
        "auth_required" => ("API 401".into(), SmokeTone::Ok),
        "blocked_or_waf" => (
            tr(lang, "Блок/WAF 403", "Blocked/WAF 403").into(),
            SmokeTone::Error,
        ),
        "rate_limited" => ("Rate Limit 429".into(), SmokeTone::Warn),
        "server_error" => (format!("HTTP {}", check.code), SmokeTone::Warn),
        "dns_error" => ("DNS err".into(), SmokeTone::Error),
        "no_aaaa" => (
            tr(lang, "Нет AAAA", "No AAAA").into(),
            SmokeTone::Warn,
        ),
        "network_error" => (
            if is_timeout {
                tr(lang, "Таймаут", "Timeout").into()
            } else {
                tr(lang, "Ошибка сети", "Net error").into()
            },
            SmokeTone::Error,
        ),
        _ => {
            if !check.err.is_empty() {
                (
                    if is_timeout {
                        tr(lang, "Таймаут", "Timeout").into()
                    } else {
                        tr(lang, "Ошибка", "Error").into()
                    },
                    SmokeTone::Error,
                )
            } else if check.code == 401 {
                ("API 401".into(), SmokeTone::Ok)
            } else if check.code == 403 {
                (
                    tr(lang, "Блок/WAF 403", "Blocked/WAF 403").into(),
                    SmokeTone::Error,
                )
            } else if check.code == 429 {
                ("Rate Limit 429".into(), SmokeTone::Warn)
            } else if check.code >= 500 {
                (format!("HTTP {}", check.code), SmokeTone::Warn)
            } else if check.code >= 300 {
                (
                    format!("{} ({})", tr(lang, "Редирект", "Redirect"), check.code),
                    SmokeTone::Warn,
                )
            } else if check.code > 0 {
                (format!("OK ({})", check.code), SmokeTone::Ok)
            } else {
                (tr(lang, "Ошибка", "Error").into(), SmokeTone::Error)
            }
        }
    }
}

pub fn valid_route(value: &str) -> bool {
    let Some((addr, bits)) = value.trim().split_once('/') else {
        return false;
    };
    match (addr.parse::<IpAddr>(), bits.parse::<u8>()) {
        (Ok(ip), Ok(n)) => n <= if ip.is_ipv4() { 32 } else { 128 },
        _ => false,
    }
}

pub fn provider_key(label: &str, providers: &[ProviderInfo]) -> Option<String> {
    let key = label
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let taken = key == "all"
        || key.trim_matches('-').is_empty()
        || providers.iter().any(|p| {
            p.key.to_lowercase() == key
                || p.label.to_lowercase() == label.to_lowercase()
                || p.label.to_lowercase() == key
                || p.host.to_lowercase() == key
        });
    (!taken).then_some(key)
}

pub fn provider_target(target: &str) -> Option<(String, Vec<String>)> {
    let ips = target
        .split(',')
        .map(|s| s.trim().parse::<IpAddr>())
        .collect::<Result<Vec<_>, _>>();
    if let Ok(ips) = ips {
        return Some((String::new(), ips.iter().map(ToString::to_string).collect()));
    }
    let domain = target.len() <= 253
        && target.contains('.')
        && target.chars().any(|c| c.is_ascii_alphabetic())
        && target.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    domain.then(|| (target.into(), Vec::new()))
}

pub fn randomize_awg30_fields(obf: &mut Obfuscation) {
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    if seed == 0 {
        seed = 0x9e3779b97f4a7c15;
    }
    let mut next_range = |lo_min: u64, lo_max: u64, hi_min: u64, hi_max: u64| -> String {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let lo = lo_min + (seed % (lo_max - lo_min + 1));
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let hi = hi_min + (seed % (hi_max - hi_min + 1));
        format!("{lo}-{hi}")
    };
    obf.awg30 = true;
    obf.content_padding_addition = next_range(5, 49, 50, 110);
    obf.max_handshake_attempts = next_range(5, 24, 25, 40);
    obf.keepalive_timeout = next_range(5, 10, 11, 25);
    obf.reject_after_time = next_range(50, 99, 100, 200);
    obf.rekey_after_time = next_range(50, 99, 100, 150);
    obf.rekey_timeout = next_range(3, 9, 10, 15);
}
