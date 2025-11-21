//! Cryptographic operations for resource pack encryption/decryption

use aes::{cipher::KeyIvInit, Aes256};
use cfb8::cipher::AsyncStreamCipher;
use rand::{distributions::Alphanumeric, thread_rng, Rng};

use crate::error::{McrpError, Result};

/// Type alias for AES-256 CFB8 encryptor
pub type Aes256Cfb8Enc = cfb8::Encryptor<Aes256>;

/// Type alias for AES-256 CFB8 decryptor
pub type Aes256Cfb8Dec = cfb8::Decryptor<Aes256>;

/// Generates a random 32-byte alphanumeric key
///
/// # Returns
///
/// A 32-byte vector containing random alphanumeric characters
pub fn generate_key() -> Vec<u8> {
    let mut rng = thread_rng();
    (0..32).map(|_| rng.sample(Alphanumeric)).collect()
}

/// Encrypts data using AES-256 CFB8 encryption
///
/// # Arguments
///
/// * `data` - Mutable reference to the data to encrypt
/// * `key` - 32-byte encryption key
///
/// # Returns
///
/// `Ok(())` on success, `Err(McrpError)` on failure
///
/// # Errors
///
/// Returns `McrpError::InvalidKeyLength` if the key length is not 32 bytes
/// Returns `McrpError::CryptoError` if encryption fails
pub fn encrypt_data(data: &mut [u8], key: &[u8]) -> Result<()> {
    if key.len() != 32 {
        return Err(McrpError::InvalidKeyLength {
            expected: 32,
            got: key.len(),
        });
    }

    let iv = &key[0..16];
    Aes256Cfb8Enc::new_from_slices(key, iv)
        .map_err(|e| McrpError::CryptoError(format!("Failed to create encryptor: {}", e)))?
        .encrypt(data);

    Ok(())
}

/// Decrypts data using AES-256 CFB8 decryption
///
/// # Arguments
///
/// * `data` - Mutable reference to the data to decrypt
/// * `key` - 32-byte decryption key
///
/// # Returns
///
/// `Ok(())` on success, `Err(McrpError)` on failure
///
/// # Errors
///
/// Returns `McrpError::InvalidKeyLength` if the key length is not 32 bytes
/// Returns `McrpError::CryptoError` if decryption fails
pub fn decrypt_data(data: &mut [u8], key: &[u8]) -> Result<()> {
    if key.len() != 32 {
        return Err(McrpError::InvalidKeyLength {
            expected: 32,
            got: key.len(),
        });
    }

    let iv = &key[0..16];
    Aes256Cfb8Dec::new_from_slices(key, iv)
        .map_err(|e| McrpError::CryptoError(format!("Failed to create decryptor: {}", e)))?
        .decrypt(data);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_key() {
        let key = generate_key();
        assert_eq!(key.len(), 32);
        // Verify all bytes are alphanumeric
        assert!(key.iter().all(|&b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = generate_key();
        let original_data = b"Hello, World! This is a test message.";
        let mut data = original_data.to_vec();

        // Encrypt
        encrypt_data(&mut data, &key).unwrap();
        assert_ne!(&data[..], original_data);

        // Decrypt
        decrypt_data(&mut data, &key).unwrap();
        assert_eq!(&data[..], original_data);
    }

    #[test]
    fn test_invalid_key_length() {
        let mut data = b"test data".to_vec();
        let short_key = b"short";

        let result = encrypt_data(&mut data, short_key);
        assert!(matches!(result, Err(McrpError::InvalidKeyLength { .. })));
    }
}
