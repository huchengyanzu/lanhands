//! 最小 CSPRNG 适配（M2 密钥生成用）。
//!
//! 为什么不引 `rand` crate：项目依赖树里 rmcp 已锁定 `rand 0.10`，再引
//! `rand 0.8`（ed25519-dalek 可选的 `rand_core` 特性所要求的 0.6 生态）会造成
//! 版本分叉与重复编译；而 `ed25519_dalek::SigningKey::from_bytes` 接受 32 字节
//! 种子并在内部完成标量展开，因此只需一个密码学安全随机字节源即可。
//!
//! 熵源：`getrandom`（Linux getrandom(2) / macOS getentropy / Windows
//! BCryptGenRandom），纯系统调用，不引 openssl。

use ed25519_dalek::SigningKey;

/// 密钥字节长度（Ed25519 seed）。
pub const KEY_BYTES: usize = 32;

/// 从操作系统 CSPRNG 读取 `n` 字节；失败即 panic（启动期密钥生成不可降级，
/// 弱随机密钥等于没有鉴权）。
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).unwrap_or_else(|e| {
        panic!("无法从操作系统熵源获取随机字节（Ed25519 密钥生成中止）: {e}");
    });
    buf
}

/// 生成新的 Ed25519 签名密钥对（seed 来自 OS CSPRNG）。
#[must_use]
pub fn generate_signing_key() -> SigningKey {
    let seed = random_bytes(KEY_BYTES);
    let arr: [u8; KEY_BYTES] = seed.try_into().expect("random_bytes 长度即为 KEY_BYTES");
    SigningKey::from_bytes(&arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_length_and_entropy() {
        let a = random_bytes(32);
        let b = random_bytes(32);
        assert_eq!(a.len(), 32);
        assert_ne!(a, b, "两次取值不应相同");
    }

    #[test]
    fn generated_keys_are_distinct() {
        let k1 = generate_signing_key();
        let k2 = generate_signing_key();
        assert_ne!(k1.to_bytes(), k2.to_bytes());
        assert_ne!(k1.verifying_key().as_bytes(), k2.verifying_key().as_bytes());
    }
}
