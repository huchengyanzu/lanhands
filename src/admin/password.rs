//! 管理面口令：Argon2id 哈希/验证 + 一次性口令生成（契约 §13；任务书 A 节）。
//!
//! argon2 0.5 API 查证来源（本地 registry `argon2-0.5.3/`）：
//! - `argon2::Argon2::default()`：Argon2id 默认参数（`password-hash` 特性）；
//! - `PasswordHasher::hash_password(pwd, salt)`：盐 `Salt::generate` 或自带；
//! - `PasswordVerifier::verify_password(pwd, &PasswordHash)`：验证；
//! - `PasswordHash::to_string()` / `PasswordHash::new(&str)`：PHC 串编解码。

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Argon2, password_hash::rand_core::OsRng};

/// 口令最小长度（`GET /admin/password-policy` 契约值：12）。
pub const MIN_PASSWORD_LENGTH: usize = 12;

/// 生成一次性随机口令（首启用；打印到 stdout 后仅存哈希）。
///
/// 形态：24 字符 base62（字母+数字），长度 ≥ [`MIN_PASSWORD_LENGTH`]。
/// 熵源：`getrandom`（与 `src/rng.rs` 同源，OS CSPRNG）。
#[must_use]
pub fn generate_one_time_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let bytes = crate::rng::random_bytes(24);
    bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// 口令哈希（Argon2id，随机盐；PHC 串形态入库）。
///
/// 盐由 `SaltString::generate(OsRng)` 生成（CSPRNG，16 字节推荐长度）；
/// 参数用 `Argon2::default()`（Argon2id v19，m=19MiB t=2 p=1——密码哈希
/// 推荐档，见 argon2 0.5.3 文档示例）。
pub fn hash_password(password: &str) -> Result<String, String> {
    let argon2 = Argon2::default();
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("口令哈希失败: {e}"))?;
    Ok(hash.to_string())
}

/// 口令验证（PHC 串解析 + Argon2id 验证）。
#[must_use]
pub fn verify_password(password: &str, phc: &str) -> bool {
    let Ok(hash) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &hash)
        .is_ok()
}

/// 口令策略校验（改密入口用；与 `password-policy` 端点同源）。
///
/// 规则（任务书 A 节）：`minLength:12` + `forbidNumericOnly:true`
/// （纯数字拒绝；混合字母/数字/符号可）。
pub fn password_policy_ok(password: &str) -> Result<(), &'static str> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err("口令长度不足 12 位");
    }
    if password.chars().all(|c| c.is_ascii_digit()) {
        return Err("口令不得为纯数字");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_time_password_meets_policy() {
        for _ in 0..20 {
            let p = generate_one_time_password();
            assert!(p.len() >= MIN_PASSWORD_LENGTH);
            assert!(password_policy_ok(&p).is_ok(), "一次性口令应满足策略: {p}");
        }
    }

    #[test]
    fn hash_and_verify_roundtrip() {
        let phc = hash_password("correct-horse-battery").unwrap();
        assert!(verify_password("correct-horse-battery", &phc));
        assert!(!verify_password("wrong-horse-battery", &phc));
        // PHC 串形态（$argon2id$v=19$...）
        assert!(phc.starts_with("$argon2id$"), "{phc}");
    }

    #[test]
    fn policy_rejects_short_and_numeric_only() {
        assert!(password_policy_ok("short1").is_err());
        assert!(password_policy_ok("123456789012").is_err());
        assert!(password_policy_ok("12345678901a").is_ok());
        assert!(password_policy_ok("abcdefghijkl").is_ok());
    }

    #[test]
    fn malformed_phc_fails_verify() {
        assert!(!verify_password("x", "not-a-phc-string"));
    }
}
