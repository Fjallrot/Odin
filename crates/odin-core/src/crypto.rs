//! End-to-End Encryption (E2EE) primitives for Odin using `ring`:
//! - Ephemeral ECDH P-256 key agreement (100% interoperable with browser WebCrypto P-256)
//! - HKDF-SHA-256 key derivation with optional zero-knowledge QR `#fragment` secret
//! - AES-256-GCM authenticated encryption with fresh 96-bit CSPRNG nonces per message

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::hkdf::{self, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const E2EE_INFO: &[u8] = b"odin-e2ee-v1";
const E2EE_AAD: &[u8] = b"odin-e2ee-v1";

/// Encrypted JSON wire envelope relayed as opaque ciphertext through Cloudflare Workers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeEnvelope {
    pub e2ee: String,
    pub iv: String,
    pub ct: String,
}

impl E2eeEnvelope {
    pub fn from_value(v: &Value) -> Option<Self> {
        if v.get("e2ee").and_then(Value::as_str) == Some("v1") {
            serde_json::from_value(v.clone()).ok()
        } else {
            None
        }
    }
}

/// Ephemeral P-256 ECDH keypair held in memory during pairing.
pub struct EphemeralEcdh {
    private_key: EphemeralPrivateKey,
    public_bytes: Vec<u8>,
}

impl EphemeralEcdh {
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .map_err(|_| anyhow!("failed to generate ephemeral P-256 keypair"))?;
        let public_bytes = private_key
            .compute_public_key()
            .map_err(|_| anyhow!("failed to compute P-256 public key"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            private_key,
            public_bytes,
        })
    }

    /// Standard Base64 of the 65-byte uncompressed SEC1 P-256 public key (`04 || X || Y`),
    /// identical to WebCrypto `exportKey("raw", publicKey)`.
    pub fn public_key_b64(&self) -> String {
        B64.encode(&self.public_bytes)
    }

    /// Completes ECDH P-256 + HKDF-SHA-256 with the peer's uncompressed SEC1 public key,
    /// returning `(aes_256_key_b64, safety_fingerprint)`.
    pub fn derive_key(
        self,
        peer_pub_b64: &str,
        pairing_code: &str,
        qr_secret: Option<&str>,
    ) -> Result<(String, String)> {
        let peer_bytes = B64
            .decode(peer_pub_b64.trim())
            .context("invalid base64 peer P-256 public key")?;
        if peer_bytes.len() != 65 || peer_bytes[0] != 0x04 {
            bail!("invalid uncompressed P-256 public key length");
        }

        let norm_code = normalize_code(pairing_code);
        let salt_str = format!("odin:{}:{}", norm_code, qr_secret.unwrap_or("").trim());
        let my_pub = self.public_bytes;

        let derived_key = agreement::agree_ephemeral(
            self.private_key,
            &UnparsedPublicKey::new(&ECDH_P256, &peer_bytes),
            |shared_secret| {
                let salt = hkdf::Salt::new(HKDF_SHA256, salt_str.as_bytes());
                let prk = salt.extract(shared_secret);
                let okm = prk
                    .expand(&[E2EE_INFO], Aes256KeyLen)
                    .map_err(|_| ())?;
                let mut key = [0u8; 32];
                okm.fill(&mut key).map_err(|_| ())?;
                Ok::<[u8; 32], ()>(key)
            },
        )
        .map_err(|_| anyhow!("ECDH P-256 key agreement failed"))?
        .map_err(|_| anyhow!("HKDF-SHA-256 key derivation failed"))?;

        let fingerprint = compute_safety_fingerprint(&my_pub, &peer_bytes, salt_str.as_bytes());
        Ok((B64.encode(derived_key), fingerprint))
    }
}

struct Aes256KeyLen;
impl hkdf::KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Generates a random 128-bit URL-safe secret embedded ONLY in the QR URL `#fragment`
/// (browsers never transmit `#fragment` to Cloudflare Workers).
pub fn generate_qr_secret() -> Result<String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| anyhow!("OS CSPRNG failed"))?;
    Ok(B64URL.encode(bytes))
}

/// Encrypts a JSON value with AES-256-GCM using a fresh 96-bit random IV.
pub fn encrypt_json(key_b64: &str, value: &Value) -> Result<E2eeEnvelope> {
    let key_bytes = decode_aes_key(key_b64)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| anyhow!("invalid AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);

    let rng = SystemRandom::new();
    let mut iv = [0u8; 12];
    rng.fill(&mut iv)
        .map_err(|_| anyhow!("OS CSPRNG failed generating nonce"))?;
    let nonce = Nonce::assume_unique_for_key(iv);

    let mut in_out = serde_json::to_vec(value)?;
    key.seal_in_place_append_tag(nonce, Aad::from(E2EE_AAD), &mut in_out)
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

    Ok(E2eeEnvelope {
        e2ee: "v1".to_string(),
        iv: B64.encode(iv),
        ct: B64.encode(in_out),
    })
}

/// Decrypts and authenticates an `E2eeEnvelope` back into a JSON value.
pub fn decrypt_json(key_b64: &str, env: &E2eeEnvelope) -> Result<Value> {
    if env.e2ee != "v1" {
        bail!("unsupported E2EE version: {}", env.e2ee);
    }
    let key_bytes = decode_aes_key(key_b64)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| anyhow!("invalid AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);

    let iv_vec = B64.decode(env.iv.trim()).context("invalid E2EE IV base64")?;
    if iv_vec.len() != 12 {
        bail!("invalid E2EE IV length");
    }
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    let nonce = Nonce::assume_unique_for_key(iv);

    let mut ct = B64
        .decode(env.ct.trim())
        .context("invalid E2EE ciphertext base64")?;
    let plaintext = key
        .open_in_place(nonce, Aad::from(E2EE_AAD), &mut ct)
        .map_err(|_| anyhow!("E2EE decryption/authentication failed (tampered or wrong key)"))?;

    serde_json::from_slice(plaintext).context("decrypted E2EE payload is not valid JSON")
}

fn decode_aes_key(key_b64: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(key_b64.trim())
        .context("invalid base64 AES-256 key")?;
    if raw.len() != 32 {
        bail!("AES-256 key must be 32 bytes, got {}", raw.len());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(key)
}

pub fn normalize_code(raw: &str) -> String {
    raw.trim()
        .to_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

fn compute_safety_fingerprint(pub_a: &[u8], pub_b: &[u8], salt: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(first);
    hasher.update(second);
    hasher.update(salt);
    let digest = hasher.finalize();
    format!(
        "{:02X}{:X}-{:X}{:02X}",
        digest[0],
        digest[1] >> 4,
        digest[1] & 0x0F,
        digest[2]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ecdh_p256_and_aes_gcm_round_trip() {
        let alice = EphemeralEcdh::generate().unwrap();
        let bob = EphemeralEcdh::generate().unwrap();
        let alice_pub = alice.public_key_b64();
        let bob_pub = bob.public_key_b64();
        let qr_secret = generate_qr_secret().unwrap();

        let (k_alice, fp_alice) = alice
            .derive_key(&bob_pub, "482 917", Some(&qr_secret))
            .unwrap();
        let (k_bob, fp_bob) = bob
            .derive_key(&alice_pub, "482917", Some(&qr_secret))
            .unwrap();

        assert_eq!(k_alice, k_bob);
        assert_eq!(fp_alice, fp_bob);

        let msg = json!({ "action": "decide", "request_id": "abc", "secret": "top-secret" });
        let enc = encrypt_json(&k_alice, &msg).unwrap();
        assert_eq!(enc.e2ee, "v1");
        assert!(!enc.ct.contains("top-secret"));

        let dec = decrypt_json(&k_bob, &enc).unwrap();
        assert_eq!(dec, msg);

        // Tampered ciphertext must fail authentication
        let mut bad = enc.clone();
        bad.ct = format!("A{}", &bad.ct[1..]);
        assert!(decrypt_json(&k_bob, &bad).is_err());
    }

    #[test]
    fn webcrypto_interop_decrypts_browser_ciphertext() {
        // Real ciphertext produced by browser WebCrypto (`WEBCRYPTO_E2EE_JS` in relay/src/index.ts)
        let key = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=";
        let env = E2eeEnvelope {
            e2ee: "v1".to_string(),
            iv: "UvLBeHN1a2RBi4US".to_string(),
            ct: "JUi05j0IuGM3KAPYBwJfAIFMlBU2r6PW8y2L3dVbbuTxvPf95SoqczAcNFm2Q+7c5AKfWA=="
                .to_string(),
        };
        let dec = decrypt_json(key, &env).unwrap();
        assert_eq!(dec, json!({ "hello": "from-webcrypto", "ok": true }));
    }
}
