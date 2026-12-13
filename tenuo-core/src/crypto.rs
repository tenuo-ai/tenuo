//! Cryptographic primitives for Tenuo.
//!
//! Keys and signatures name their algorithm, as the wire format does
//! (`[algorithm, bytes]`). [`SignatureAlgorithm`] lists the algorithms this
//! build implements; today that is Ed25519 alone.
//!
//! ## Security Properties
//!
//! 1. **Domain Separation**: All signatures include a context prefix (`tenuo-warrant-v1`)
//!    to prevent cross-protocol attacks.
//!
//! 2. **Batch Verification**: For deep delegation chains, use `verify_batch` to verify
//!    multiple signatures in a single pass (~3x faster than sequential).

use crate::error::{Error, Result};
use crate::SIGNATURE_CONTEXT;
use ed25519_dalek::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    Signature as DalekSignature, Signer, SigningKey as Ed25519SigningKey, VerifyingKey,
};
use pkcs8::LineEnding;
use rand::TryRng;
use secrecy::{CloneableSecret, ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const ED25519_SECRET_KEY_LEN: usize = 32;
const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;

/// A signature algorithm for warrant keys and signatures, by its wire
/// format identifier (wire format, Section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// Ed25519: 32-byte public keys, 64-byte signatures.
    Ed25519, //Djb's gift to the world.
}

impl SignatureAlgorithm {
    /// The identifier that tags keys and signatures on the wire.
    pub const fn id(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
        }
    }

    /// The algorithm with this wire identifier, or `None` when this build
    /// does not implement it.
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Ed25519),
            _ => None,
        }
    }

    /// The length of a public key in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PUBLIC_KEY_LEN,
        }
    }

    /// The length of a signature in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SIGNATURE_LEN,
        }
    }

    /// The length of the secret key bytes [`SigningKey`] loads and exports.
    pub const fn secret_key_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SECRET_KEY_LEN,
        }
    }

    /// The algorithm's name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
        }
    }
}

impl std::fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A signing key for creating and signing warrants.
///
/// Contains the private key wrapped in `SecretBox` for:
/// 1. Guaranteed zeroization on drop
/// 2. Prevention of accidental logging (Debug is redacted)
/// 3. Safe cloning (zeroizes the old memory)
#[derive(Clone)]
pub struct SigningKey {
    signing_key: SecretBox<SecretKeyInner>,
}

// One variant per algorithm.
// ed25519-dalek SigningKey implements ZeroizeOnDrop.
// We implement Zeroize as a no-op because the inner type handles it on Drop.
#[derive(Clone)]
enum SecretKeyInner {
    Ed25519(Ed25519SigningKey),
}

impl Zeroize for SecretKeyInner {
    fn zeroize(&mut self) {
        match self {
            // ed25519-dalek SigningKey implements ZeroizeOnDrop.
            Self::Ed25519(_) => {}
        }
    }
}

/// Marker trait for Secrecy to allow cloning SecretBox<T>
impl CloneableSecret for SecretKeyInner {}

// Custom Debug to match secrecy's behavior (redacted)
impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("signing_key", &"***SECRET***")
            .finish()
    }
}

impl SigningKey {
    fn from_ed25519(signing_key: Ed25519SigningKey) -> Self {
        Self {
            signing_key: SecretBox::new(Box::new(SecretKeyInner::Ed25519(signing_key))),
        }
    }

    /// Generate a new random Ed25519 signing key.
    ///
    /// [`Self::generate_for`] is the form that names the algorithm.
    pub fn generate() -> Self {
        Self::generate_for(SignatureAlgorithm::Ed25519)
    }

    /// Generate a new random signing key for `algorithm`.
    pub fn generate_for(algorithm: SignatureAlgorithm) -> Self {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let mut key_bytes = Zeroizing::new([0u8; ED25519_SECRET_KEY_LEN]);
                rand::rngs::SysRng
                    .try_fill_bytes(key_bytes.as_mut())
                    .expect("OS RNG unavailable — cannot generate signing key");
                Self::from_ed25519(Ed25519SigningKey::from_bytes(&key_bytes))
            }
        }
    }

    /// Create an Ed25519 signing key from secret key bytes.
    ///
    /// [`Self::from_algorithm_bytes`] is the form that names the algorithm.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self::from_ed25519(Ed25519SigningKey::from_bytes(bytes))
    }

    /// Create a signing key for `algorithm` from its secret key bytes.
    ///
    /// Fails when the length is not the algorithm's
    /// [`secret_key_len`](SignatureAlgorithm::secret_key_len).
    pub fn from_algorithm_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let bytes: &[u8; ED25519_SECRET_KEY_LEN] = bytes
                    .try_into()
                    .map_err(|_| Error::CryptoError("invalid secret key length".to_string()))?;
                Ok(Self::from_bytes(bytes))
            }
        }
    }

    /// The algorithm this key signs with.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self.signing_key.expose_secret() {
            SecretKeyInner::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// Get the public key.
    pub fn public_key(&self) -> PublicKey {
        match self.signing_key.expose_secret() {
            SecretKeyInner::Ed25519(key) => PublicKey {
                inner: PublicKeyInner::Ed25519(key.verifying_key()),
            },
        }
    }

    /// Sign a message with context prefix.
    ///
    /// The actual signed data is: `SIGNATURE_CONTEXT || message`
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.sign_raw(&Self::prefix_message(message))
    }

    /// Sign raw bytes (no Tenuo warrant prefix).
    ///
    /// Use only when `message` already includes protocol-specific domain separation.
    /// For warrants and PoP, use [`Self::sign`].
    pub fn sign_raw(&self, message: &[u8]) -> Signature {
        match self.signing_key.expose_secret() {
            SecretKeyInner::Ed25519(key) => Signature {
                inner: SignatureInner::Ed25519(key.sign(message).to_bytes()),
            },
        }
    }

    /// Get the secret key bytes of an Ed25519 key.
    ///
    /// [`Self::secret_bytes`] is the form that works for every algorithm.
    pub fn secret_key_bytes(&self) -> [u8; 32] {
        match self.signing_key.expose_secret() {
            SecretKeyInner::Ed25519(key) => key.to_bytes(),
        }
    }

    /// The secret key bytes, as [`Self::from_algorithm_bytes`] takes them.
    /// The buffer is zeroized when dropped.
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self.signing_key.expose_secret() {
            SecretKeyInner::Ed25519(key) => Zeroizing::new(key.as_bytes().to_vec()),
        }
    }

    /// Prefix a message with the context string for domain separation.
    fn prefix_message(message: &[u8]) -> Vec<u8> {
        let mut prefixed = Vec::with_capacity(SIGNATURE_CONTEXT.len() + message.len());
        prefixed.extend_from_slice(SIGNATURE_CONTEXT);
        prefixed.extend_from_slice(message);
        prefixed
    }

    /// Create a signing key from a PEM string.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let signing_key = Ed25519SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| Error::CryptoError(format!("Invalid PEM: {}", e)))?;
        Ok(Self::from_ed25519(signing_key))
    }

    /// Convert the signing key to a PEM string.
    pub fn to_pem(&self) -> String {
        match self.signing_key.expose_secret() {
            SecretKeyInner::Ed25519(key) => key
                .to_pkcs8_pem(LineEnding::LF)
                .map(|s| s.to_string())
                .unwrap_or_else(|e| format!("error generating pem: {}", e)),
        }
    }
}

/// A public key for verifying warrant signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    inner: PublicKeyInner,
}

// One variant per algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PublicKeyInner {
    Ed25519(VerifyingKey),
}

impl PublicKey {
    /// Create an Ed25519 public key from bytes.
    ///
    /// [`Self::from_algorithm_bytes`] is the form that names the algorithm.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let verifying_key =
            VerifyingKey::from_bytes(bytes).map_err(|e| Error::CryptoError(e.to_string()))?;
        // Reject small-order / weak public keys to prevent cofactor attacks.
        // An attacker controlling a weak key (order dividing the cofactor 8) can sometimes
        // forge signatures that verify against multiple distinct messages.
        if verifying_key.is_weak() {
            return Err(Error::CryptoError(
                "small-order or weak public key rejected — cofactor attack surface".to_string(),
            ));
        }
        Ok(Self {
            inner: PublicKeyInner::Ed25519(verifying_key),
        })
    }

    /// Create a public key for `algorithm` from its key bytes.
    ///
    /// Fails when the length is not the algorithm's
    /// [`public_key_len`](SignatureAlgorithm::public_key_len) or the bytes
    /// are not a usable key.
    pub fn from_algorithm_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let bytes: &[u8; ED25519_PUBLIC_KEY_LEN] = bytes
                    .try_into()
                    .map_err(|_| Error::CryptoError("invalid public key length".to_string()))?;
                Self::from_bytes(bytes)
            }
        }
    }

    /// The algorithm this key verifies.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match &self.inner {
            PublicKeyInner::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// The key bytes. Their length depends on the algorithm.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.inner {
            PublicKeyInner::Ed25519(key) => key.as_bytes(),
        }
    }

    /// The key bytes as an owned vector.
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Get an Ed25519 public key as bytes.
    ///
    /// [`Self::as_bytes`] is the form that works for every algorithm.
    pub fn to_bytes(&self) -> [u8; 32] {
        match &self.inner {
            PublicKeyInner::Ed25519(key) => key.to_bytes(),
        }
    }

    /// Get a short fingerprint of the public key (first 16 hex chars).
    ///
    /// Useful for audit logs and receipts where full key isn't needed.
    pub fn fingerprint(&self) -> String {
        hex::encode(&self.as_bytes()[..8])
    }

    /// Verify a signature against a message.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        self.verify_raw(&SigningKey::prefix_message(message), signature)
    }

    /// Verify a signature over raw bytes (no warrant context prefix).
    ///
    /// A signature of another algorithm than the key's is rejected.
    pub fn verify_raw(&self, message: &[u8], signature: &Signature) -> Result<()> {
        match (&self.inner, &signature.inner) {
            // Use verify_strict: additionally rejects small-order R points and non-canonical s
            // scalars, closing the cofactor / signature-malleability gap that default verify
            // leaves open.
            (PublicKeyInner::Ed25519(key), SignatureInner::Ed25519(bytes)) => key
                .verify_strict(message, &DalekSignature::from_bytes(bytes))
                .map_err(|e| Error::SignatureInvalid(e.to_string())),
            // With a second algorithm, every other pairing is a mismatch:
            // return `algorithm_mismatch(self.algorithm(), signature.algorithm())`.
        }
    }

    /// Create a public key from a PEM string.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let verifying_key = VerifyingKey::from_public_key_pem(pem)
            .map_err(|e| Error::CryptoError(format!("Invalid PEM: {}", e)))?;
        Self::from_bytes(&verifying_key.to_bytes())
    }

    /// Convert the public key to a PEM string.
    pub fn to_pem(&self) -> String {
        match &self.inner {
            PublicKeyInner::Ed25519(key) => key
                .to_public_key_pem(LineEnding::LF)
                .map(|s| s.to_string())
                .unwrap_or_else(|e| format!("error generating pem: {}", e)),
        }
    }
}

impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.algorithm().hash(state);
        self.as_bytes().hash(state);
    }
}

fn algorithm_mismatch(key: SignatureAlgorithm, signature: SignatureAlgorithm) -> Error {
    Error::SignatureInvalid(format!(
        "signature algorithm {signature} does not match key algorithm {key}"
    ))
}

/// Batch verify multiple signatures in a single pass.
///
/// This is significantly faster than verifying each signature individually
/// when you have many signatures to check (e.g., deep delegation chains).
///
/// Uses random linear combinations internally for security.
///
/// # Example
///
/// ```rust,ignore
/// let items: Vec<(&PublicKey, &[u8], &Signature)> = chain
///     .iter()
///     .map(|w| (w.issuer(), w.payload_bytes(), w.signature()))
///     .collect();
/// verify_batch(&items)?;
/// ```
pub fn verify_batch(items: &[(&PublicKey, &[u8], &Signature)]) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }

    // Prepare prefixed messages
    let prefixed_messages: Vec<Vec<u8>> = items
        .iter()
        .map(|(_, msg, _)| SigningKey::prefix_message(msg))
        .collect();
    let prefixed: Vec<(&PublicKey, &[u8], &Signature)> = items
        .iter()
        .zip(&prefixed_messages)
        .map(|((pk, _, sig), msg)| (*pk, msg.as_slice(), *sig))
        .collect();

    verify_batch_raw(&prefixed)
}

/// Batch verify signatures when the caller has already prepared the fully
/// domain-separated messages (i.e. `SIGNATURE_CONTEXT || <payload>`).
///
/// Prefer this over `verify_batch` in hot paths that can build the prefixed
/// buffer in a single allocation (e.g. chain verification), since it avoids
/// re-prefixing each item.
///
/// Items are grouped by algorithm. An item whose signature is of another
/// algorithm than its key fails the whole batch.
pub fn verify_batch_raw(items: &[(&PublicKey, &[u8], &Signature)]) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }

    // One group per algorithm. An algorithm without batch verification
    // would verify its group item by item with `PublicKey::verify_raw`.
    let mut messages: Vec<&[u8]> = Vec::with_capacity(items.len());
    let mut signatures: Vec<DalekSignature> = Vec::with_capacity(items.len());
    let mut verifying_keys: Vec<VerifyingKey> = Vec::with_capacity(items.len());

    for (key, message, signature) in items {
        if key.algorithm() != signature.algorithm() {
            return Err(algorithm_mismatch(key.algorithm(), signature.algorithm()));
        }
        match (&key.inner, &signature.inner) {
            (PublicKeyInner::Ed25519(key), SignatureInner::Ed25519(bytes)) => {
                messages.push(message);
                signatures.push(DalekSignature::from_bytes(bytes));
                verifying_keys.push(*key);
            }
        }
    }

    if messages.is_empty() {
        return Ok(());
    }
    ed25519_dalek::verify_batch(&messages, &signatures, &verifying_keys)
        .map_err(|e| Error::SignatureInvalid(format!("batch verification failed: {}", e)))
}

/// Write the wire form `[algorithm, bytes]`.
fn serialize_tagged<S>(
    serializer: S,
    algorithm: SignatureAlgorithm,
    bytes: &[u8],
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeTuple;
    let mut tup = serializer.serialize_tuple(2)?;
    tup.serialize_element(&algorithm.id())?;
    tup.serialize_element(&serde_bytes::Bytes::new(bytes))?;
    tup.end()
}

/// A CBOR byte string (major type 2); rejects integer sequences.
struct StrictBytes(Vec<u8>);

impl<'de> serde::Deserialize<'de> for StrictBytes {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct BytesVisitor;

        impl serde::de::Visitor<'_> for BytesVisitor {
            type Value = StrictBytes;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a byte string")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictBytes(v.to_vec()))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictBytes(v))
            }
        }

        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

/// Reads the wire form `[algorithm, bytes]`. An identifier this build does
/// not implement is an error; the length of `bytes` is for the caller to
/// check against the algorithm.
struct TaggedBytesVisitor {
    expecting: &'static str,
}

impl<'de> serde::de::Visitor<'de> for TaggedBytesVisitor {
    type Value = (SignatureAlgorithm, Vec<u8>);

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str(self.expecting)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let id: u8 = seq
            .next_element()?
            .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;

        let algorithm = SignatureAlgorithm::from_id(id)
            .ok_or_else(|| serde::de::Error::custom(format!("unsupported algorithm id: {}", id)))?;

        let StrictBytes(bytes) = seq
            .next_element()?
            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;

        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
            return Err(serde::de::Error::invalid_length(3, &self));
        }

        Ok((algorithm, bytes))
    }
}

impl Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            // Text form: the base64url of an Ed25519 key, with no algorithm tag.
            serializer.serialize_str(&base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                self.to_bytes(),
            ))
        } else {
            serialize_tagged(serializer, self.algorithm(), self.as_bytes())
        }
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let (algorithm, bytes) = if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let bytes =
                base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &s)
                    .map_err(serde::de::Error::custom)?;
            (SignatureAlgorithm::Ed25519, bytes)
        } else {
            deserializer.deserialize_tuple(
                2,
                TaggedBytesVisitor {
                    expecting: "a public key array [algo, bytes]",
                },
            )?
        };
        if bytes.len() != algorithm.public_key_len() {
            return Err(serde::de::Error::custom("invalid public key length"));
        }
        PublicKey::from_algorithm_bytes(algorithm, &bytes).map_err(serde::de::Error::custom)
    }
}

/// A signature by a [`SigningKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    inner: SignatureInner,
}

// One variant per algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignatureInner {
    Ed25519([u8; ED25519_SIGNATURE_LEN]),
}

impl Signature {
    /// Create an Ed25519 signature from bytes.
    ///
    /// [`Self::from_algorithm_bytes`] is the form that names the algorithm.
    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self> {
        Ok(Self {
            inner: SignatureInner::Ed25519(*bytes),
        })
    }

    /// Create a signature of `algorithm` from its bytes.
    ///
    /// Fails when the length is not the algorithm's
    /// [`signature_len`](SignatureAlgorithm::signature_len).
    pub fn from_algorithm_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let bytes: &[u8; ED25519_SIGNATURE_LEN] = bytes
                    .try_into()
                    .map_err(|_| Error::CryptoError("invalid signature length".to_string()))?;
                Self::from_bytes(bytes)
            }
        }
    }

    /// The algorithm that made this signature.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match &self.inner {
            SignatureInner::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// The signature bytes. Their length depends on the algorithm.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.inner {
            SignatureInner::Ed25519(bytes) => bytes,
        }
    }

    /// The signature bytes as an owned vector.
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Get an Ed25519 signature as bytes.
    ///
    /// [`Self::as_bytes`] is the form that works for every algorithm.
    pub fn to_bytes(&self) -> [u8; 64] {
        match &self.inner {
            SignatureInner::Ed25519(bytes) => *bytes,
        }
    }
}

impl Serialize for Signature {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            // Text form: the base64url of an Ed25519 signature, with no algorithm tag.
            serializer.serialize_str(&base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                self.to_bytes(),
            ))
        } else {
            serialize_tagged(serializer, self.algorithm(), self.as_bytes())
        }
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let (algorithm, bytes) = if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let bytes =
                base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &s)
                    .map_err(serde::de::Error::custom)?;
            (SignatureAlgorithm::Ed25519, bytes)
        } else {
            deserializer.deserialize_tuple(
                2,
                TaggedBytesVisitor {
                    expecting: "a signature array [algo, bytes]",
                },
            )?
        };
        if bytes.len() != algorithm.signature_len() {
            return Err(serde::de::Error::custom("invalid signature length"));
        }
        Signature::from_algorithm_bytes(algorithm, &bytes).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generation() {
        let keypair = SigningKey::generate();
        let public_key = keypair.public_key();
        assert_eq!(public_key.to_bytes().len(), 32);
    }

    #[test]
    fn test_sign_and_verify() {
        let keypair = SigningKey::generate();
        let message = b"test message";
        let signature = keypair.sign(message);

        assert!(keypair.public_key().verify(message, &signature).is_ok());
    }

    #[test]
    fn rfc8032_signature_vector_is_unchanged() {
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let seed: [u8; 32] = seed.try_into().unwrap();
        let expected_public =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let expected_signature = hex::decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();

        let key = SigningKey::from_bytes(&seed);
        let signature = key.sign_raw(b"");

        assert_eq!(key.public_key().to_bytes().as_slice(), expected_public);
        assert_eq!(signature.to_bytes().as_slice(), expected_signature);
        assert!(key.public_key().verify_raw(b"", &signature).is_ok());
    }

    #[test]
    fn legacy_pkcs8_and_spki_pem_remain_compatible() {
        const PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
-----END PRIVATE KEY-----\n";
        const PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n\
-----END PUBLIC KEY-----\n";

        let signing_key = SigningKey::from_pem(PRIVATE_PEM).unwrap();
        let public_key = PublicKey::from_pem(PUBLIC_PEM).unwrap();

        assert_eq!(signing_key.public_key(), public_key);
        assert_eq!(
            SigningKey::from_pem(&signing_key.to_pem())
                .unwrap()
                .secret_key_bytes(),
            signing_key.secret_key_bytes()
        );
        assert_eq!(
            PublicKey::from_pem(&public_key.to_pem()).unwrap(),
            public_key
        );
    }

    #[test]
    fn weak_public_key_is_rejected_from_pem() {
        const WEAK_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
-----END PUBLIC KEY-----\n";

        assert!(PublicKey::from_bytes(&[0; 32]).is_err());
        assert!(PublicKey::from_pem(WEAK_PUBLIC_PEM).is_err());
    }

    #[test]
    fn binary_key_and_signature_reject_trailing_tuple_elements() {
        let key = SigningKey::generate();
        let public_key = key.public_key();
        let signature = key.sign_raw(b"message");

        let key_tuple = (
            SignatureAlgorithm::Ed25519.id(),
            serde_bytes::ByteBuf::from(public_key.to_bytes().to_vec()),
            0u8,
        );
        let key_bytes = crate::wire::to_vec(&key_tuple).unwrap();
        assert!(ciborium::de::from_reader::<PublicKey, _>(&key_bytes[..]).is_err());

        let signature_tuple = (
            SignatureAlgorithm::Ed25519.id(),
            serde_bytes::ByteBuf::from(signature.to_bytes().to_vec()),
            0u8,
        );
        let signature_bytes = crate::wire::to_vec(&signature_tuple).unwrap();
        assert!(ciborium::de::from_reader::<Signature, _>(&signature_bytes[..]).is_err());
    }

    #[test]
    fn test_verify_wrong_message_fails() {
        let keypair = SigningKey::generate();
        let message = b"test message";
        let signature = keypair.sign(message);

        let wrong_message = b"wrong message";
        assert!(keypair
            .public_key()
            .verify(wrong_message, &signature)
            .is_err());
    }

    #[test]
    fn test_verify_wrong_key_fails() {
        let keypair1 = SigningKey::generate();
        let keypair2 = SigningKey::generate();
        let message = b"test message";
        let signature = keypair1.sign(message);

        assert!(keypair2.public_key().verify(message, &signature).is_err());
    }

    #[test]
    fn test_keypair_from_bytes() {
        let keypair = SigningKey::generate();
        let bytes = keypair.secret_key_bytes();
        let restored = SigningKey::from_bytes(&bytes);

        assert_eq!(
            keypair.public_key().to_bytes(),
            restored.public_key().to_bytes()
        );
    }

    #[test]
    fn test_context_prefix_prevents_cross_protocol() {
        let keypair = SigningKey::generate();
        let message = b"test message";
        let signature = keypair.sign(message);

        // Manually create a signature without context prefix
        // This should fail verification
        // Manually create a signature without context prefix
        // This should fail verification
        let raw = Ed25519SigningKey::from_bytes(&keypair.secret_key_bytes()).sign(message);
        let wrong_signature = Signature::from_bytes(&raw.to_bytes()).unwrap();

        assert!(keypair
            .public_key()
            .verify(message, &wrong_signature)
            .is_err());
        assert!(keypair.public_key().verify(message, &signature).is_ok());
    }

    #[test]
    fn test_batch_verification() {
        let kp1 = SigningKey::generate();
        let kp2 = SigningKey::generate();
        let kp3 = SigningKey::generate();

        let msg1 = b"message 1";
        let msg2 = b"message 2";
        let msg3 = b"message 3";

        let sig1 = kp1.sign(msg1);
        let sig2 = kp2.sign(msg2);
        let sig3 = kp3.sign(msg3);

        let pk1 = kp1.public_key();
        let pk2 = kp2.public_key();
        let pk3 = kp3.public_key();

        // All valid - should pass
        let items = vec![
            (&pk1, msg1.as_slice(), &sig1),
            (&pk2, msg2.as_slice(), &sig2),
            (&pk3, msg3.as_slice(), &sig3),
        ];
        assert!(verify_batch(&items).is_ok());

        // One invalid - should fail
        let bad_items = vec![
            (&pk1, msg1.as_slice(), &sig1),
            (&pk2, msg1.as_slice(), &sig2), // Wrong message
            (&pk3, msg3.as_slice(), &sig3),
        ];
        assert!(verify_batch(&bad_items).is_err());
    }

    #[test]
    fn algorithm_ids_round_trip_and_unknown_ids_are_rejected() {
        let ed = SignatureAlgorithm::Ed25519;
        assert_eq!(ed.id(), 1);
        assert_eq!(SignatureAlgorithm::from_id(1), Some(ed));
        assert_eq!((ed.public_key_len(), ed.signature_len()), (32, 64));
        assert_eq!(ed.secret_key_len(), 32);
        assert_eq!(ed.to_string(), "Ed25519");
        for id in (0..=u8::MAX).filter(|id| *id != 1) {
            assert_eq!(SignatureAlgorithm::from_id(id), None, "id {id}");
        }
    }

    fn rfc8032_key() -> SigningKey {
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        SigningKey::from_algorithm_bytes(SignatureAlgorithm::Ed25519, &seed).unwrap()
    }

    #[test]
    fn agile_accessors_agree_with_the_fixed_size_ones() {
        let key = rfc8032_key();
        let public_key = key.public_key();
        let signature = key.sign(b"message");

        assert_eq!(key.algorithm(), SignatureAlgorithm::Ed25519);
        assert_eq!(public_key.algorithm(), SignatureAlgorithm::Ed25519);
        assert_eq!(signature.algorithm(), SignatureAlgorithm::Ed25519);

        assert_eq!(key.secret_bytes().as_slice(), key.secret_key_bytes());
        assert_eq!(public_key.as_bytes(), public_key.to_bytes());
        assert_eq!(public_key.to_vec(), public_key.to_bytes());
        assert_eq!(signature.as_bytes(), signature.to_bytes());
        assert_eq!(signature.to_vec(), signature.to_bytes());

        let ed = SignatureAlgorithm::Ed25519;
        assert_eq!(
            PublicKey::from_algorithm_bytes(ed, public_key.as_bytes()).unwrap(),
            public_key
        );
        assert_eq!(
            Signature::from_algorithm_bytes(ed, signature.as_bytes()).unwrap(),
            signature
        );
        assert_eq!(
            SigningKey::from_algorithm_bytes(ed, &key.secret_bytes())
                .unwrap()
                .public_key(),
            public_key
        );
    }

    #[test]
    fn from_algorithm_bytes_rejects_wrong_lengths() {
        let ed = SignatureAlgorithm::Ed25519;
        let key = rfc8032_key();
        let public_key = key.public_key().to_vec();
        let signature = key.sign(b"message").to_vec();

        for len in [0, 31, 33, 64] {
            let mut bytes = public_key.clone();
            bytes.resize(len, 7);
            assert!(
                PublicKey::from_algorithm_bytes(ed, &bytes).is_err(),
                "{len}"
            );
            assert!(
                SigningKey::from_algorithm_bytes(ed, &bytes).is_err(),
                "{len}"
            );
        }
        for len in [0, 32, 63, 65] {
            let mut bytes = signature.clone();
            bytes.resize(len, 7);
            assert!(
                Signature::from_algorithm_bytes(ed, &bytes).is_err(),
                "{len}"
            );
        }
        // The weak-key check applies on this path too.
        assert!(PublicKey::from_algorithm_bytes(ed, &[0; 32]).is_err());
    }

    /// The CBOR of a key and a signature, pinned byte for byte:
    /// `82` array(2), `01` Ed25519, then a byte string of 32 or 64 bytes.
    #[test]
    fn binary_wire_bytes_are_unchanged() {
        let key = rfc8032_key();
        let public_key = key.public_key();
        let signature = key.sign_raw(b"");

        let key_wire = crate::wire::to_vec(&public_key).unwrap();
        assert_eq!(
            hex::encode(&key_wire),
            "82015820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let signature_wire = crate::wire::to_vec(&signature).unwrap();
        assert_eq!(
            hex::encode(&signature_wire),
            "82015840e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );

        let decoded: PublicKey = ciborium::de::from_reader(&key_wire[..]).unwrap();
        assert_eq!(decoded, public_key);
        let decoded: Signature = ciborium::de::from_reader(&signature_wire[..]).unwrap();
        assert_eq!(decoded, signature);
    }

    #[test]
    fn text_form_is_unchanged() {
        let key = rfc8032_key();
        let public_key = key.public_key();
        let signature = key.sign_raw(b"");

        let key_json = serde_json::to_string(&public_key).unwrap();
        assert_eq!(key_json, r#""11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo""#);
        assert_eq!(
            serde_json::from_str::<PublicKey>(&key_json).unwrap(),
            public_key
        );

        let signature_json = serde_json::to_string(&signature).unwrap();
        assert_eq!(
            signature_json,
            r#""5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw""#
        );
        assert_eq!(
            serde_json::from_str::<Signature>(&signature_json).unwrap(),
            signature
        );

        assert!(serde_json::from_str::<PublicKey>(r#""AAAA""#).is_err());
        assert!(serde_json::from_str::<Signature>(&key_json).is_err());
    }

    #[test]
    fn binary_form_rejects_unknown_algorithms_and_wrong_lengths() {
        let key = rfc8032_key();
        let public_key = key.public_key().to_vec();
        let signature = key.sign_raw(b"").to_vec();

        let encode = |id: u8, bytes: &[u8]| {
            crate::wire::to_vec(&(id, serde_bytes::ByteBuf::from(bytes.to_vec()))).unwrap()
        };
        let key_ok = |wire: &[u8]| ciborium::de::from_reader::<PublicKey, _>(wire).is_ok();
        let signature_ok = |wire: &[u8]| ciborium::de::from_reader::<Signature, _>(wire).is_ok();

        assert!(key_ok(&encode(1, &public_key)));
        assert!(signature_ok(&encode(1, &signature)));

        for id in [0, 2, 3, 4, 255] {
            assert!(!key_ok(&encode(id, &public_key)), "id {id}");
            assert!(!signature_ok(&encode(id, &signature)), "id {id}");
        }
        // Each type takes only its own length.
        assert!(!key_ok(&encode(1, &signature)));
        assert!(!signature_ok(&encode(1, &public_key)));
        assert!(!key_ok(&encode(1, &public_key[..31])));
        assert!(!signature_ok(&encode(1, &signature[..63])));
        assert!(!key_ok(&encode(1, &[])));
        assert!(!signature_ok(&encode(1, &[])));

        // Non-byte-string CBOR (e.g., an array of integers) is rejected.
        let key_as_int_array = crate::wire::to_vec(&(1u8, public_key)).unwrap();
        let sig_as_int_array = crate::wire::to_vec(&(1u8, signature)).unwrap();
        assert!(!key_ok(&key_as_int_array));
        assert!(!signature_ok(&sig_as_int_array));
    }

    #[test]
    fn generate_for_creates_a_key_of_the_requested_algorithm() {
        let key = SigningKey::generate_for(SignatureAlgorithm::Ed25519);
        let public_key = key.public_key();
        let signature = key.sign(b"message");

        assert_eq!(key.algorithm(), SignatureAlgorithm::Ed25519);
        assert_eq!(public_key.algorithm(), SignatureAlgorithm::Ed25519);
        assert_eq!(signature.algorithm(), SignatureAlgorithm::Ed25519);
        assert!(public_key.verify(b"message", &signature).is_ok());
    }

    #[test]
    fn algorithm_mismatch_is_a_signature_error() {
        let ed = SignatureAlgorithm::Ed25519;
        let err = algorithm_mismatch(ed, ed);
        assert!(matches!(err, Error::SignatureInvalid(_)));
        assert_eq!(err.code(), crate::error::ErrorCode::SignatureInvalid);
    }

    #[test]
    fn batch_raw_matches_one_by_one_verification() {
        let keys: Vec<SigningKey> = (0..4).map(|_| SigningKey::generate()).collect();
        let public_keys: Vec<PublicKey> = keys.iter().map(SigningKey::public_key).collect();
        let messages: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 40]).collect();
        let signatures: Vec<Signature> = keys
            .iter()
            .zip(&messages)
            .map(|(key, message)| key.sign_raw(message))
            .collect();

        let items: Vec<(&PublicKey, &[u8], &Signature)> = (0..4)
            .map(|i| (&public_keys[i], messages[i].as_slice(), &signatures[i]))
            .collect();
        assert!(verify_batch_raw(&items).is_ok());
        assert!(verify_batch_raw(&[]).is_ok());
        assert!(verify_batch(&[]).is_ok());
        for (key, message, signature) in &items {
            assert!(key.verify_raw(message, signature).is_ok());
        }

        // A signature moved to another item fails the batch and that item.
        let mut swapped = items.clone();
        swapped[1].2 = &signatures[2];
        assert!(verify_batch_raw(&swapped).is_err());
        assert!(swapped[1].0.verify_raw(swapped[1].1, swapped[1].2).is_err());

        // The prefixed and raw entry points check the same bytes.
        let signed: Vec<Signature> = keys
            .iter()
            .zip(&messages)
            .map(|(key, message)| key.sign(message))
            .collect();
        let prefixed: Vec<(&PublicKey, &[u8], &Signature)> = (0..4)
            .map(|i| (&public_keys[i], messages[i].as_slice(), &signed[i]))
            .collect();
        assert!(verify_batch(&prefixed).is_ok());
        assert!(verify_batch_raw(&prefixed).is_err());
    }
}
