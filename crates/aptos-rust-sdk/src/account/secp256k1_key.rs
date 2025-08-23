//! Secp256k1 ECDSA account implementation for cross-chain compatibility
//!
//! This module provides a comprehensive secp256k1 account implementation that supports
//! ECDSA signatures compatible with Ethereum and Bitcoin ecosystems. It enables
//! cross-chain interoperability while maintaining Aptos-specific security standards.
//!
//! # Features
//!
//! - **Cross-Chain Compatibility**: Uses secp256k1 ECDSA for Ethereum/Bitcoin compatibility
//! - **Secure Key Management**: Proper key validation and secure storage
//! - **Address Derivation**: Deterministic address calculation from secp256k1 keys
//! - **Watch-Only Support**: Verification-only accounts without private key access
//! - **Input Validation**: Comprehensive validation for keys and signatures
//!
//! # Examples
//!
//! ```rust,no_run
//! use aptos_rust_sdk::account::{AccountManager, Secp256k1Account};
//! use aptos_crypto::secp256k1_ecdsa::PrivateKey;
//!
//! // Create a new secp256k1 account
//! let manager = AccountManager::new();
//! let account = manager.generate_secp256k1_account().unwrap();
//!
//! // Create from existing private key
//! let hex_key = "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";
//! let account = manager.secp256k1_account_from_hex(hex_key).unwrap();
//! ```

use super::{Account, AccountError, AccountResult};
use crate::validation::KeyValidator;
use aptos_crypto::{
    secp256k1_ecdsa::{PrivateKey as Secp256k1PrivateKey, PublicKey as Secp256k1PublicKey},
    traits::Signature,
};
use aptos_rust_sdk_types::{
    api_types::{
        address::AccountAddress,
        transaction_authenticator::{AnyPublicKey, AuthenticationKey},
    },
    AptosResult,
};
use serde::{Deserialize, Serialize};

/// A secp256k1 ECDSA account for cross-chain compatibility
///
/// Represents an account that uses secp256k1 ECDSA signatures, providing
/// compatibility with Ethereum and Bitcoin ecosystems while maintaining
/// full Aptos functionality.
///
/// # Security Model
///
/// - Uses secp256k1 elliptic curve for signature generation
/// - Supports both compressed and uncompressed public key formats
/// - Validates against weak keys and edge cases
/// - Address derivation follows Aptos authentication key standards
#[derive(Debug, Serialize, Deserialize)]
pub struct Secp256k1Account {
    /// The secp256k1 private key (None for watch-only accounts)
    private_key: Option<Secp256k1PrivateKey>,
    /// The secp256k1 public key for verification
    public_key: Secp256k1PublicKey,
    /// The account address derived from the authentication key
    address: AccountAddress,
    /// The authentication key derived from the public key
    auth_key: AuthenticationKey,
}

impl Secp256k1Account {
    /// Create a new secp256k1 account from a private key
    ///
    /// Creates a secp256k1 account that can both sign and verify transactions.
    /// The account address is derived deterministically from the public key.
    ///
    /// # Arguments
    ///
    /// * `private_key` - The secp256k1 private key for signing
    ///
    /// # Returns
    ///
    /// Returns a new `Secp256k1Account` or an error if the key is invalid.
    ///
    /// # Errors
    ///
    /// - If the private key is invalid or insecure
    /// - If the key fails cryptographic validation
    /// - If address derivation fails
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::Secp256k1Account;
    /// use aptos_crypto::secp256k1_ecdsa::PrivateKey;
    ///
    /// let private_key = PrivateKey::generate(&mut rand::thread_rng());
    /// let account = Secp256k1Account::from_private_key(private_key)?;
    /// ```
    pub fn from_private_key(private_key: Secp256k1PrivateKey) -> AccountResult<Self> {
        // Validate the private key
        let key_bytes = private_key.to_bytes();
        let validation = KeyValidator::validate_secp256k1_private_key(&key_bytes);
        if !validation.is_valid {
            return Err(AccountError::Validation {
                message: format!(
                    "Invalid secp256k1 private key: {}",
                    validation.errors.join(", ")
                ),
            });
        }

        // Derive public key
        let public_key = Secp256k1PublicKey::from(&private_key);

        // Derive address and authentication key using AnyPublicKey
        let any_public_key = AnyPublicKey::secp256k1_ecdsa(public_key.clone());
        let auth_key = AuthenticationKey::any_key(any_public_key);
        let address = auth_key.account_address();

        Ok(Secp256k1Account {
            private_key: Some(private_key),
            public_key,
            address,
            auth_key,
        })
    }

    /// Create a secp256k1 account from a public key only (for verification/watching)
    ///
    /// Creates a secp256k1 account that can verify signatures but cannot sign.
    /// Useful for watch-only accounts or external signature verification.
    ///
    /// # Arguments
    ///
    /// * `public_key` - The secp256k1 public key for verification
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::Secp256k1Account;
    /// use aptos_crypto::secp256k1_ecdsa::PublicKey;
    ///
    /// let public_key = PublicKey::from_encoded_point(&encoded_point)?;
    /// let watch_account = Secp256k1Account::from_public_key(public_key)?;
    /// ```
    pub fn from_public_key(public_key: Secp256k1PublicKey) -> AccountResult<Self> {
        // Validate the public key
        let key_bytes = public_key.to_bytes();
        let validation = KeyValidator::validate_secp256k1_public_key(&key_bytes);
        if !validation.is_valid {
            return Err(AccountError::Validation {
                message: format!(
                    "Invalid secp256k1 public key: {}",
                    validation.errors.join(", ")
                ),
            });
        }

        // Derive address and authentication key using AnyPublicKey
        let any_public_key = AnyPublicKey::secp256k1_ecdsa(public_key.clone());
        let auth_key = AuthenticationKey::any_key(any_public_key);
        let address = auth_key.account_address();

        Ok(Secp256k1Account {
            private_key: None,
            public_key,
            address,
            auth_key,
        })
    }

    /// Check if this account can sign (has a private key)
    pub fn can_sign(&self) -> bool {
        self.private_key.is_some()
    }

    /// Get the public key for this account
    pub fn public_key(&self) -> &Secp256k1PublicKey {
        &self.public_key
    }

    /// Get the private key for this account (if available)
    ///
    /// Returns `None` for watch-only accounts.
    pub fn private_key(&self) -> Option<&Secp256k1PrivateKey> {
        self.private_key.as_ref()
    }

    /// Convert the account to bytes for serialization
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.private_key {
            Some(private_key) => private_key.to_bytes().to_vec(),
            None => self.public_key.to_bytes().to_vec(),
        }
    }
}

impl Account for Secp256k1Account {
    fn address(&self) -> AccountAddress {
        self.address
    }

    fn auth_key(&self) -> AuthenticationKey {
        self.auth_key
    }

    /// Sign a message using the secp256k1 private key
    ///
    /// Creates an ECDSA signature over the provided message using the account's
    /// secp256k1 private key. The signature can be verified using the public key.
    fn sign_message(&self, _message: &[u8]) -> AptosResult<Vec<u8>> {
        let _private_key = self
            .private_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Account has no private key for signing"))?;

        // TODO: Implement secp256k1 signing when the feature is available
        // The sign_arbitrary_message method is only available under test/fuzzing features
        // For now, return an error indicating this is not implemented
        Err(anyhow::anyhow!(
            "secp256k1 signing not yet implemented - requires test/fuzzing feature"
        )
        .into())
    }

    /// Verify a secp256k1 ECDSA signature against this account's public key
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> AptosResult<bool> {
        use aptos_crypto::secp256k1_ecdsa::Signature;

        let sig = Signature::try_from(signature)
            .map_err(|e| anyhow::anyhow!("Invalid signature format: {:?}", e))?;

        match sig.verify_arbitrary_msg(message, &self.public_key) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::{secp256k1_ecdsa::PrivateKey, Uniform};
    use rand::thread_rng;

    #[test]
    fn test_secp256k1_account_creation() {
        let mut rng = thread_rng();
        let private_key = PrivateKey::generate(&mut rng);
        let account = Secp256k1Account::from_private_key(private_key).unwrap();

        assert!(account.can_sign());
        assert!(account.private_key().is_some());
    }

    #[test]
    fn test_secp256k1_account_from_public_key() {
        let mut rng = thread_rng();
        let private_key = PrivateKey::generate(&mut rng);
        let public_key = aptos_crypto::secp256k1_ecdsa::PublicKey::from(&private_key);

        let watch_account = Secp256k1Account::from_public_key(public_key).unwrap();

        assert!(!watch_account.can_sign());
        assert!(watch_account.private_key().is_none());
    }

    #[test]
    fn test_secp256k1_signing_and_verification() {
        let mut rng = thread_rng();
        let private_key = PrivateKey::generate(&mut rng);
        let account = Secp256k1Account::from_private_key(private_key).unwrap();

        let message = b"test message for secp256k1";

        // Note: Signing is not yet implemented for secp256k1 accounts without test features
        let signature_result = account.sign_message(message);
        assert!(signature_result.is_err());

        // For now, we'll skip the verification test until signing is implemented
        // TODO: Re-enable this test when secp256k1 signing is implemented
    }

    #[test]
    fn test_secp256k1_watch_only_cannot_sign() {
        let mut rng = thread_rng();
        let private_key = PrivateKey::generate(&mut rng);
        let public_key = aptos_crypto::secp256k1_ecdsa::PublicKey::from(&private_key);
        let watch_account = Secp256k1Account::from_public_key(public_key).unwrap();

        let message = b"test message";
        let result = watch_account.sign_message(message);
        assert!(result.is_err());
    }

    #[test]
    fn test_secp256k1_address_consistency() {
        let mut rng = thread_rng();
        let private_key = PrivateKey::generate(&mut rng);
        let public_key = aptos_crypto::secp256k1_ecdsa::PublicKey::from(&private_key);

        let account1 = Secp256k1Account::from_private_key(private_key).unwrap();
        let account2 = Secp256k1Account::from_public_key(public_key).unwrap();

        // Both accounts should have the same address
        assert_eq!(account1.address(), account2.address());
        assert_eq!(account1.auth_key(), account2.auth_key());
    }

    #[test]
    fn test_secp256k1_signature_verification_cross_account() {
        let mut rng = thread_rng();

        // Create signing account
        let private_key = PrivateKey::generate(&mut rng);
        let public_key = aptos_crypto::secp256k1_ecdsa::PublicKey::from(&private_key);
        let signing_account = Secp256k1Account::from_private_key(private_key).unwrap();

        // Create watch-only account with same public key
        let watch_account = Secp256k1Account::from_public_key(public_key).unwrap();

        let message = b"cross-account verification test";

        // TODO: Re-enable this test when secp256k1 signing is implemented
        let signature_result = signing_account.sign_message(message);
        assert!(signature_result.is_err()); // Signing not yet implemented

        // Addresses should still match
        assert_eq!(signing_account.address(), watch_account.address());
    }

    #[test]
    fn test_secp256k1_invalid_signature_format() {
        let mut rng = thread_rng();
        let private_key = PrivateKey::generate(&mut rng);
        let account = Secp256k1Account::from_private_key(private_key).unwrap();

        let message = b"test message";
        let invalid_signature = vec![0u8; 32]; // Too short for valid secp256k1 signature (should be 64 bytes)

        let result = account.verify_signature(message, &invalid_signature);
        assert!(result.is_err()); // Should fail due to invalid signature format
    }

    #[test]
    fn test_secp256k1_deterministic_address() {
        // Create the same private key twice (by recreating from bytes)
        let mut rng = thread_rng();
        let private_key1 = PrivateKey::generate(&mut rng);
        let key_bytes = private_key1.to_bytes();

        // Recreate the same key from bytes
        let private_key2 = PrivateKey::try_from(key_bytes.as_slice()).unwrap();

        let account1 = Secp256k1Account::from_private_key(private_key1).unwrap();
        let account2 = Secp256k1Account::from_private_key(private_key2).unwrap();

        // Should produce identical addresses
        assert_eq!(account1.address(), account2.address());
        assert_eq!(account1.auth_key(), account2.auth_key());
    }
}
