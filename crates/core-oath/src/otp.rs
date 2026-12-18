//! OATH 的 OTP 计算与 secret 解析。
//!
//! - HOTP 按 RFC 4226，TOTP 按 RFC 6238；
//! - 支持 Base32（RFC 4648，宽松空白/大小写）、十六进制与 otpauth URI；
//! - SHA-1 在 core-crypto 中没有现成实现，这里实现 RFC 3174 仅供 OATH 兼容计算
//!   （不用于任何安全用途），并用 RFC 2202/4226/6238 向量验证；
//! - secret 使用 `Zeroizing`，错误文本绝不包含 secret 原文。

use ::hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::OathError;

/// OATH 支持的 HMAC 算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OathAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl OathAlgorithm {
    /// YKOATH KEY 载荷中的算法编号。
    pub const fn id(self) -> u8 {
        match self {
            Self::Sha1 => 1,
            Self::Sha256 => 2,
            Self::Sha512 => 3,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Sha1),
            2 => Some(Self::Sha256),
            3 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// 解析 "SHA1"/"SHA-1"/"sha256" 等写法。
    pub fn parse(name: &str) -> Option<Self> {
        let normalized: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        match normalized.as_str() {
            "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// OATH 凭据类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OathKind {
    Totp,
    Hotp,
}

impl OathKind {
    /// YKOATH KEY 载荷中的类型位。
    pub const fn type_byte(self) -> u8 {
        match self {
            Self::Totp => 0x20,
            Self::Hotp => 0x10,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Totp => "TOTP",
            Self::Hotp => "HOTP",
        }
    }

    pub fn from_type_byte(byte: u8) -> Option<Self> {
        match byte & 0xF0 {
            0x20 => Some(Self::Totp),
            0x10 => Some(Self::Hotp),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// SHA-1（仅用于 OATH 兼容）
// ---------------------------------------------------------------------------

/// RFC 3174 SHA-1。
///
/// 仅用于 OATH/TOTP 兼容计算（RFC 6238 允许 SHA-1），不用于签名或密钥派生。
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..20].copy_from_slice(&sha1(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + msg.len());
    let mut outer = Vec::with_capacity(BLOCK + 20);
    for byte in key_block.iter() {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5C);
    }
    inner.extend_from_slice(msg);
    outer.extend_from_slice(&sha1(&inner));
    let out = sha1(&outer);
    key_block.fill(0);
    inner.fill(0);
    outer.fill(0);
    out
}

/// 对任意算法计算 HMAC（返回完整摘要）。
pub fn hmac(secret: &[u8], msg: &[u8], algorithm: OathAlgorithm) -> Zeroizing<Vec<u8>> {
    match algorithm {
        OathAlgorithm::Sha1 => Zeroizing::new(hmac_sha1(secret, msg).to_vec()),
        OathAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)
                .expect("HMAC-SHA256 接受任意 key 长度");
            mac.update(msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        OathAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(secret)
                .expect("HMAC-SHA512 接受任意 key 长度");
            mac.update(msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
    }
}

fn truncate(digest: &[u8], digits: u8) -> Result<String, OathError> {
    if digits != 6 && digits != 8 {
        return Err(OathError::InvalidDigits(digits));
    }
    if digest.len() < 20 {
        return Err(OathError::Format("HMAC 摘要长度不足".into()));
    }
    let offset = (digest[digest.len() - 1] & 0x0F) as usize;
    if offset + 4 > digest.len() {
        return Err(OathError::Format("HMAC 动态截断偏移越界".into()));
    }
    let binary = u32::from_be_bytes([
        digest[offset],
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) & 0x7FFF_FFFF;
    let modulo = 10u32.pow(digits as u32);
    Ok(format!(
        "{:0width$}",
        binary % modulo,
        width = digits as usize
    ))
}

/// RFC 4226 HOTP。
pub fn hotp(
    secret: &[u8],
    counter: u64,
    digits: u8,
    algorithm: OathAlgorithm,
) -> Result<String, OathError> {
    if secret.is_empty() {
        return Err(OathError::InvalidSecret);
    }
    let digest = hmac(secret, &counter.to_be_bytes(), algorithm);
    truncate(&digest, digits)
}

/// RFC 6238 TOTP（时间为 Unix 秒）。
pub fn totp(
    secret: &[u8],
    unix_time: u64,
    period: u32,
    digits: u8,
    algorithm: OathAlgorithm,
) -> Result<String, OathError> {
    if period == 0 {
        return Err(OathError::Format("TOTP 周期不能为 0".into()));
    }
    hotp(secret, unix_time / period as u64, digits, algorithm)
}

/// 当前时间步。
pub fn totp_step(unix_time: u64, period: u32) -> u64 {
    if period == 0 {
        return 0;
    }
    unix_time / period as u64
}

/// 距离下一个时间步的剩余秒数（与 Python 参考 `period - ts % period` 一致）。
pub fn remaining_seconds(unix_time: u64, period: u32) -> u32 {
    if period == 0 {
        return 0;
    }
    let rem = (unix_time % period as u64) as u32;
    period - rem
}

// ---------------------------------------------------------------------------
// secret 解析
// ---------------------------------------------------------------------------

/// 宽松 Base32 解码：忽略空白、大小写不敏感、允许 `=` padding。
pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>, OathError> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 5 / 8));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut seen = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '=' {
            break;
        }
        let value = match ch.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err(OathError::InvalidSecret),
        };
        seen = true;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if !seen || out.is_empty() {
        return Err(OathError::InvalidSecret);
    }
    Ok(out)
}

/// 解析 secret：`is_hex` 为真时按十六进制，否则按 Base32。
pub fn decode_secret(input: &str, is_hex: bool) -> Result<Zeroizing<Vec<u8>>, OathError> {
    if is_hex {
        let trimmed: String = input.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = hex::decode(trimmed).map_err(|_| OathError::InvalidSecret)?;
        if bytes.is_empty() {
            return Err(OathError::InvalidSecret);
        }
        Ok(Zeroizing::new(bytes))
    } else {
        decode_base32(input)
    }
}

/// 解析后的 otpauth URI。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpAuthUri {
    pub kind: OathKind,
    pub name: String,
    pub issuer: Option<String>,
    pub secret: Zeroizing<String>,
    pub algorithm: OathAlgorithm,
    pub digits: u8,
    pub counter: u64,
    pub period: u32,
}

impl OtpAuthUri {
    /// 账户名：label 中没有 `:` 时补上 issuer 前缀（与 Python 参考一致）。
    pub fn account_name(&self) -> String {
        match &self.issuer {
            Some(issuer) if !self.name.contains(':') => format!("{issuer}:{}", self.name),
            _ => self.name.clone(),
        }
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => {
                        out.push((hi * 16 + lo) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_params(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|item| !item.is_empty())
        .map(|item| match item.split_once('=') {
            Some((key, value)) => (percent_decode(key), percent_decode(value)),
            None => (percent_decode(item), String::new()),
        })
        .collect()
}

fn query_first<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// 解析 `otpauth://totp/...` / `otpauth://hotp/...`。
///
/// 错误信息只包含字段名，不回显 secret。
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpAuthUri, OathError> {
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| OathError::Format("URI 必须是 otpauth:// 开头".into()))?;
    if !scheme.eq_ignore_ascii_case("otpauth") {
        return Err(OathError::Format("URI 必须是 otpauth:// 开头".into()));
    }
    let (authority, tail) = match rest.split_once('/') {
        Some((authority, tail)) => (authority, tail),
        None => (rest, ""),
    };
    let (authority, tail) = match authority.split_once('?') {
        Some((authority, query)) => (authority, format!("?{query}{tail}")),
        None => (authority, tail.to_string()),
    };
    let kind = match authority.to_ascii_lowercase().as_str() {
        "totp" => OathKind::Totp,
        "hotp" => OathKind::Hotp,
        other => return Err(OathError::Format(format!("不支持的 otpauth 类型: {other}"))),
    };
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, query),
        None => (tail.as_str(), ""),
    };
    let label = percent_decode(path.trim_start_matches('/'));
    if label.is_empty() {
        return Err(OathError::Format("otpauth URI 缺少账户名".into()));
    }
    let params = query_params(query);
    let secret = query_first(&params, "secret")
        .ok_or_else(|| OathError::Format("otpauth URI 缺少 secret 参数".into()))?;
    if secret.is_empty() {
        return Err(OathError::InvalidSecret);
    }
    let issuer = query_first(&params, "issuer").map(str::to_string);
    let algorithm = match query_first(&params, "algorithm") {
        Some(name) => {
            OathAlgorithm::parse(name).ok_or_else(|| OathError::Format("不支持的算法".into()))?
        }
        None => OathAlgorithm::Sha1,
    };
    let digits = match query_first(&params, "digits") {
        Some(value) => value
            .parse::<u8>()
            .map_err(|_| OathError::Format("digits 参数无效".into()))?,
        None => 6,
    };
    if digits != 6 && digits != 8 {
        return Err(OathError::InvalidDigits(digits));
    }
    let counter = match query_first(&params, "counter") {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| OathError::Format("counter 参数无效".into()))?,
        None => 0,
    };
    let period = match query_first(&params, "period") {
        Some(value) => value
            .parse::<u32>()
            .map_err(|_| OathError::Format("period 参数无效".into()))?,
        None => 30,
    };
    if period == 0 {
        return Err(OathError::Format("period 参数无效".into()));
    }
    Ok(OtpAuthUri {
        kind,
        name: label,
        issuer,
        secret: Zeroizing::new(secret.to_string()),
        algorithm,
        digits,
        counter,
        period,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_rfc3174_vectors() {
        assert_eq!(
            hex::encode(sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn hmac_sha1_matches_rfc2202() {
        // RFC 2202 test case 1
        assert_eq!(
            hex::encode(hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        // RFC 2202 test case 2
        assert_eq!(
            hex::encode(hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn hotp_matches_rfc4226() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(
                hotp(secret, counter as u64, 6, OathAlgorithm::Sha1).unwrap(),
                *code,
                "counter={counter}"
            );
        }
    }

    #[test]
    fn totp_matches_rfc6238() {
        let sha1_secret = b"12345678901234567890";
        let sha256_secret = b"12345678901234567890123456789012";
        let sha512_secret = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases = [
            (59u64, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (time, sha1, sha256, sha512) in cases {
            assert_eq!(
                totp(sha1_secret, time, 30, 8, OathAlgorithm::Sha1).unwrap(),
                sha1
            );
            assert_eq!(
                totp(sha256_secret, time, 30, 8, OathAlgorithm::Sha256).unwrap(),
                sha256
            );
            assert_eq!(
                totp(sha512_secret, time, 30, 8, OathAlgorithm::Sha512).unwrap(),
                sha512
            );
        }
    }

    #[test]
    fn totp_step_and_remaining() {
        assert_eq!(totp_step(59, 30), 1);
        assert_eq!(remaining_seconds(59, 30), 1);
        assert_eq!(remaining_seconds(60, 30), 30);
        assert_eq!(remaining_seconds(0, 30), 30);
        assert_eq!(remaining_seconds(10, 0), 0);
    }

    #[test]
    fn base32_decoding() {
        assert_eq!(
            &*decode_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890"
        );
        assert_eq!(
            &*decode_base32("gezd gnbv gy3t qojq gezd gnbv gy3t qojq====").unwrap(),
            b"12345678901234567890"
        );
        assert!(decode_base32("").is_err());
        assert!(decode_base32("0189").is_err());
    }

    #[test]
    fn secret_decoding_hex_and_base32() {
        assert_eq!(&*decode_secret("31323334", true).unwrap(), b"1234");
        assert!(decode_secret("zz", true).is_err());
        assert!(decode_secret("", true).is_err());
        assert_eq!(&*decode_secret("GEZDGNA", false).unwrap(), b"1234");
    }

    #[test]
    fn otpauth_uri_parsing() {
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=30";
        let parsed = parse_otpauth_uri(uri).unwrap();
        assert_eq!(parsed.kind, OathKind::Totp);
        assert_eq!(parsed.name, "GitHub:alice");
        assert_eq!(parsed.issuer.as_deref(), Some("GitHub"));
        assert_eq!(parsed.algorithm, OathAlgorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 30);
        assert_eq!(parsed.account_name(), "GitHub:alice");

        let parsed = parse_otpauth_uri(
            "otpauth://hotp/Example?secret=JBSWY3DPEHPK3PXP&issuer=Example&counter=5",
        )
        .unwrap();
        assert_eq!(parsed.kind, OathKind::Hotp);
        assert_eq!(parsed.counter, 5);
        assert_eq!(parsed.account_name(), "Example:Example");
    }

    #[test]
    fn otpauth_uri_percent_decoding() {
        let parsed =
            parse_otpauth_uri("otpauth://totp/Acme%3Abo%20b?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(parsed.name, "Acme:bo b");
    }

    #[test]
    fn otpauth_uri_errors_do_not_echo_secret() {
        let err = parse_otpauth_uri("otpauth://totp/x?secret=").unwrap_err();
        assert!(!err.to_string().contains("secret="));
        let err = parse_otpauth_uri("http://totp/x?secret=JBSWY3DPEHPK3PXP").unwrap_err();
        assert!(!err.to_string().contains("JBSWY3DP"));
        let err =
            parse_otpauth_uri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7").unwrap_err();
        assert!(!err.to_string().contains("JBSWY3DP"));
    }
}
