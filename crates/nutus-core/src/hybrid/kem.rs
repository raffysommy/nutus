// SPDX-License-Identifier: GPL-3.0-or-later
//! ML-KEM-768 (FIPS 203) through libcrux.

use libcrux_ml_kem::mlkem768;
use zeroize::Zeroizing;

use super::HybridError;

/// KEM algorithm id for ML-KEM-768 in handshake payloads.
pub const KEM_ALG_MLKEM768: u64 = 1;
/// Encapsulation (public) key length.
pub const PUBLIC_KEY_LEN: usize = 1184;
/// Ciphertext length.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Key generation seed length (d || z).
pub const SEED_LEN: usize = 64;
/// Encapsulation randomness length.
pub const ENCAPS_RAND_LEN: usize = 32;
/// Shared secret length.
pub const SHARED_SECRET_LEN: usize = 32;

/// An ML-KEM-768 key pair, persisted as its 64-byte seed.
pub struct KemKeyPair {
    seed: Zeroizing<[u8; SEED_LEN]>,
    inner: mlkem768::MlKem768KeyPair,
}

impl std::fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("public_key", &hex::encode(&self.public_key()[..8]))
            .finish()
    }
}

impl Clone for KemKeyPair {
    fn clone(&self) -> Self {
        Self::from_seed(&self.seed)
    }
}

impl KemKeyPair {
    /// Derives the key pair from a seed (FIPS 203 `ML-KEM.KeyGen_internal(d, z)`).
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self {
            seed: Zeroizing::new(*seed),
            inner: mlkem768::generate_key_pair(*seed),
        }
    }

    /// Generates a fresh key pair from the OS random source.
    pub fn generate() -> Result<Self, HybridError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| HybridError::Random)?;
        Ok(Self::from_seed(&seed))
    }

    /// The seed, for storage under a Keystore or keychain key.
    #[must_use]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The encapsulation key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.inner.public_key().as_slice()
    }

    /// Decapsulates a ciphertext addressed to this key.
    pub fn decapsulate(
        &self,
        ct: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, HybridError> {
        let ct: [u8; CIPHERTEXT_LEN] = ct
            .try_into()
            .map_err(|_| HybridError::frame("bad ML-KEM ciphertext length"))?;
        let ct = mlkem768::MlKem768Ciphertext::from(ct);
        Ok(Zeroizing::new(mlkem768::decapsulate(
            self.inner.private_key(),
            &ct,
        )))
    }
}

/// Checks length and FIPS 203 modulus check of an encapsulation key.
pub fn validate_public_key(pk: &[u8]) -> Result<mlkem768::MlKem768PublicKey, HybridError> {
    let arr: [u8; PUBLIC_KEY_LEN] = pk.try_into().map_err(|_| HybridError::BadKemPublicKey)?;
    let pk = mlkem768::MlKem768PublicKey::from(arr);
    if mlkem768::validate_public_key(&pk) {
        Ok(pk)
    } else {
        Err(HybridError::BadKemPublicKey)
    }
}

/// Encapsulates to `pk` with the given randomness.
pub(crate) fn encapsulate(
    pk: &[u8],
    rand: [u8; ENCAPS_RAND_LEN],
) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), HybridError> {
    let pk = validate_public_key(pk)?;
    let (ct, ss) = mlkem768::encapsulate(&pk, rand);
    Ok((ct.as_slice().to_vec(), Zeroizing::new(ss)))
}
