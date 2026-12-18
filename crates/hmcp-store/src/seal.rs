//! Envelope encryption for a refresh token: AES-256-GCM under a data key made for this write, the data key wrapped by `Keys`
//! (Key Vault's non-exported key). The additional authenticated data is `org|agent|vendor` (the organization's id and the Halo agent id), so a
//! ciphertext copied into another person's row, another organization's, or another vendor's, fails to open instead of handing
//! one person another's access.
use crate::Subject;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmcp_platform::keys::{Keys, Wrapped};
use rand::RngCore;
use std::fmt;
use zeroize::Zeroizing;

/// What goes in the row. None of it opens without the wrapping key.
pub(crate) struct Sealed {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub wrapped: Wrapped,
}

pub(crate) fn aad(s: &Subject, vendor: &str) -> Vec<u8> {
    format!("{}|{}|{vendor}", s.org, s.agent).into_bytes()
}

/// Why a stored token couldn't be read. `Keys` is the wrapping key's trouble (try again later); `Damaged` means the key worked
/// and the ciphertext didn't open, which no retry fixes: it was tampered with, moved, or written under another key.
#[derive(Debug)]
pub(crate) enum OpenError {
    Keys(anyhow::Error),
    Damaged,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Keys(_) => f.write_str("the wrapping key couldn't unwrap the data key"),
            OpenError::Damaged => f.write_str("the stored token couldn't be read"),
        }
    }
}

impl std::error::Error for OpenError {}

pub(crate) async fn seal(
    keys: &dyn Keys,
    who: &Subject,
    vendor: &str,
    plaintext: &str,
) -> anyhow::Result<Sealed> {
    let mut dek = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut dek[..]);
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = {
        let cipher = Aes256Gcm::new((&*dek).into());
        cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: &aad(who, vendor),
                },
            )
            .map_err(|_| anyhow::anyhow!("encryption failed"))?
    };
    let wrapped = keys.wrap(&dek[..]).await?;
    Ok(Sealed {
        ciphertext,
        nonce: nonce.to_vec(),
        wrapped,
    })
}

pub(crate) async fn open(
    keys: &dyn Keys,
    who: &Subject,
    vendor: &str,
    ciphertext: &[u8],
    nonce: &[u8],
    wrapped: &Wrapped,
) -> Result<Zeroizing<String>, OpenError> {
    let dek = keys.unwrap(wrapped).await.map_err(OpenError::Keys)?;
    let key: &[u8; 32] = (&dek[..]).try_into().map_err(|_| OpenError::Damaged)?;
    if nonce.len() != 12 {
        return Err(OpenError::Damaged);
    }
    let cipher = Aes256Gcm::new(key.into());
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad(who, vendor),
            },
        )
        .map_err(|_| OpenError::Damaged)?;
    let plain = Zeroizing::new(plain);
    String::from_utf8(plain.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| OpenError::Damaged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcp_platform::keys::LocalKeys;
    use uuid::Uuid;

    fn keys() -> LocalKeys {
        LocalKeys::new(&"ab".repeat(32)).unwrap()
    }
    fn who() -> Subject {
        Subject::new(Uuid::from_u128(1), 42)
    }

    #[tokio::test]
    async fn round_trips_and_hides_the_plaintext() {
        let k = keys();
        let s = seal(&k, &who(), "halo", "rt-test-not-real").await.unwrap();
        assert!(
            !s.ciphertext.windows(16).any(|w| w == b"rt-test-not-real"),
            "the ciphertext holds no plaintext"
        );
        assert_eq!(s.nonce.len(), 12);
        assert_eq!(
            s.ciphertext.len(),
            "rt-test-not-real".len() + 16,
            "plaintext plus the 16-byte tag"
        );
        assert_eq!(
            &**open(&k, &who(), "halo", &s.ciphertext, &s.nonce, &s.wrapped)
                .await
                .unwrap(),
            "rt-test-not-real"
        );
    }

    #[tokio::test]
    async fn every_write_has_its_own_data_key_and_nonce() {
        let k = keys();
        let a = seal(&k, &who(), "halo", "same").await.unwrap();
        let b = seal(&k, &who(), "halo", "same").await.unwrap();
        assert_ne!(a.ciphertext, b.ciphertext);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(
            a.wrapped.bytes, b.wrapped.bytes,
            "a fresh data key per write"
        );
    }

    #[tokio::test]
    async fn a_ciphertext_moved_to_another_agent_org_or_vendor_does_not_open() {
        let k = keys();
        let s = seal(&k, &who(), "halo", "rt-test-not-real").await.unwrap();
        let cases = [
            (Subject::new(Uuid::from_u128(1), 43), "halo"), // another agent of the same org
            (Subject::new(Uuid::from_u128(2), 42), "halo"), // the same agent number at another org
            (Subject::new(Uuid::from_u128(1), 4), "2halo"), // the delimiter can't be shifted
            (who(), "ninja"),
        ];
        for (sub, vendor) in cases {
            let r = open(&k, &sub, vendor, &s.ciphertext, &s.nonce, &s.wrapped).await;
            assert!(matches!(r, Err(OpenError::Damaged)), "{sub:?}|{vendor}");
        }
    }

    #[tokio::test]
    async fn a_flipped_bit_does_not_open() {
        let k = keys();
        let s = seal(&k, &who(), "halo", "rt-test-not-real").await.unwrap();
        let mut ct = s.ciphertext.clone();
        ct[0] ^= 1;
        assert!(matches!(
            open(&k, &who(), "halo", &ct, &s.nonce, &s.wrapped).await,
            Err(OpenError::Damaged)
        ));
        assert!(matches!(
            open(
                &k,
                &who(),
                "halo",
                &s.ciphertext,
                &s.nonce[..11],
                &s.wrapped
            )
            .await,
            Err(OpenError::Damaged)
        ));
    }

    #[tokio::test]
    async fn a_wrapping_key_failure_is_not_damage() {
        let s = seal(&keys(), &who(), "halo", "rt-test-not-real")
            .await
            .unwrap();
        let other = LocalKeys::new(&"cd".repeat(32)).unwrap();
        assert!(
            matches!(
                open(&other, &who(), "halo", &s.ciphertext, &s.nonce, &s.wrapped).await,
                Err(OpenError::Keys(_))
            ),
            "the wrong key is the key's trouble, retried later, not a reason to sign in again"
        );
    }
}
