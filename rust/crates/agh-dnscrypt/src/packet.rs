//! DNSCrypt query and response encryption.

use std::time::{SystemTime, UNIX_EPOCH};

use chacha20::{
    cipher::{
        consts::{U10, U16, U32},
        generic_array::GenericArray,
    },
    hchacha,
};
use crypto_secretbox::{
    Key, Nonce, XChaCha20Poly1305, XSalsa20Poly1305,
    aead::{Aead, KeyInit},
};
use getrandom::fill;
use salsa20::hsalsa;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Construction, Error, framing};

const CLIENT_MAGIC_LEN: usize = 8;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const RESOLVER_MAGIC: &[u8; 8] = b"r6fnvWj8";
const AUTH_TAG_LEN: usize = 16;
const MIN_DNS_PACKET_SIZE: usize = 17;

/// The client fields needed to authenticate a response to one encrypted query.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QueryContext {
    pub client_nonce: [u8; NONCE_LEN],
    pub shared_key: [u8; KEY_LEN],
}

/// Generates the first 12 bytes of the DNSCrypt client nonce.
pub(crate) fn client_nonce() -> Result<[u8; 12], Error> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::msg(format!("getting system time: {e}")))?
        .as_nanos() as u64;
    let mut nonce = [0; 12];
    nonce[..8].copy_from_slice(&nanos.to_be_bytes());
    fill(&mut nonce[8..]).map_err(|e| Error::msg(format!("generating nonce: {e}")))?;
    Ok(nonce)
}

/// Encrypts a DNS packet for a resolver.
#[cfg(test)]
pub(crate) fn encrypt_query(
    construction: Construction,
    client_magic: &[u8; CLIENT_MAGIC_LEN],
    client_secret: &[u8; KEY_LEN],
    client_public: &[u8; KEY_LEN],
    resolver_public: &[u8; KEY_LEN],
    dns_packet: &[u8],
) -> Result<(Vec<u8>, QueryContext), Error> {
    let shared_key = derive_shared_key(construction, client_secret, resolver_public)?;
    encrypt_query_with_shared(
        construction,
        client_magic,
        client_public,
        &shared_key,
        dns_packet,
    )
}

/// Encrypts a DNS packet with a key already derived for the session.
pub(crate) fn encrypt_query_with_shared(
    construction: Construction,
    client_magic: &[u8; CLIENT_MAGIC_LEN],
    client_public: &[u8; KEY_LEN],
    shared_key: &[u8; KEY_LEN],
    dns_packet: &[u8],
) -> Result<(Vec<u8>, QueryContext), Error> {
    let mut nonce = [0; NONCE_LEN];
    nonce[..12].copy_from_slice(&client_nonce()?);
    let encrypted = seal(construction, shared_key, &nonce, &framing::pad(dns_packet))?;
    let mut query = Vec::with_capacity(CLIENT_MAGIC_LEN + KEY_LEN + 12 + encrypted.len());
    query.extend_from_slice(client_magic);
    query.extend_from_slice(client_public);
    query.extend_from_slice(&nonce[..12]);
    query.extend_from_slice(&encrypted);
    Ok((
        query,
        QueryContext {
            client_nonce: nonce,
            shared_key: *shared_key,
        },
    ))
}

/// Decrypts an encrypted client query and returns its packet and response context.
pub(crate) fn decrypt_query(
    construction: Construction,
    client_magic: &[u8; CLIENT_MAGIC_LEN],
    resolver_secret: &[u8; KEY_LEN],
    query: &[u8],
) -> Result<(Vec<u8>, QueryContext), Error> {
    let header_len = CLIENT_MAGIC_LEN + KEY_LEN + 12;
    if query.len() < header_len + AUTH_TAG_LEN + MIN_DNS_PACKET_SIZE {
        return Err(Error::msg(
            "dnscrypt query is invalid and cannot be decrypted",
        ));
    }
    if &query[..CLIENT_MAGIC_LEN] != client_magic {
        return Err(Error::msg("dnscrypt query contains invalid client magic"));
    }
    let client_public: [u8; KEY_LEN] = query[CLIENT_MAGIC_LEN..CLIENT_MAGIC_LEN + KEY_LEN]
        .try_into()
        .map_err(|_| invalid_query())?;
    let mut nonce = [0; NONCE_LEN];
    nonce[..12].copy_from_slice(&query[CLIENT_MAGIC_LEN + KEY_LEN..header_len]);
    let shared_key = derive_shared_key(construction, resolver_secret, &client_public)?;
    let plaintext = open(construction, &shared_key, &nonce, &query[header_len..])
        .map_err(|_| invalid_query())?;
    let packet = framing::unpad(&plaintext)
        .map_err(|e| Error::wrap(format!("remove packet padding: {e}"), e))?
        .to_vec();
    Ok((
        packet,
        QueryContext {
            client_nonce: nonce,
            shared_key,
        },
    ))
}

/// Encrypts a DNS response using the nonce from the corresponding query.
pub(crate) fn encrypt_response(
    construction: Construction,
    context: QueryContext,
    packet: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut nonce = context.client_nonce;
    fill(&mut nonce[12..16]).map_err(|e| Error::msg(format!("generating nonce: {e}")))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::msg(format!("getting system time: {e}")))?
        .as_nanos() as u64;
    nonce[16..].copy_from_slice(&nanos.to_be_bytes());
    let encrypted = seal(
        construction,
        &context.shared_key,
        &nonce,
        &framing::pad(packet),
    )?;
    let mut response = Vec::with_capacity(RESOLVER_MAGIC.len() + NONCE_LEN + encrypted.len());
    response.extend_from_slice(RESOLVER_MAGIC);
    response.extend_from_slice(&nonce);
    response.extend_from_slice(&encrypted);
    Ok(response)
}

/// Decrypts a DNSCrypt response and checks the client half of its nonce.
pub(crate) fn decrypt_response(
    construction: Construction,
    shared_key: &[u8; KEY_LEN],
    client_nonce: &[u8; NONCE_LEN],
    response: &[u8],
) -> Result<Vec<u8>, Error> {
    let header_len = RESOLVER_MAGIC.len() + NONCE_LEN;
    if response.len() < header_len + AUTH_TAG_LEN + MIN_DNS_PACKET_SIZE {
        return Err(Error::msg(
            "dnscrypt response is invalid and cannot be decrypted",
        ));
    }
    if &response[..RESOLVER_MAGIC.len()] != RESOLVER_MAGIC {
        return Err(Error::msg(
            "dnscrypt response contains invalid resolver magic",
        ));
    }
    let nonce: [u8; NONCE_LEN] = response[RESOLVER_MAGIC.len()..header_len]
        .try_into()
        .map_err(|_| invalid_response())?;
    if nonce[..12] != client_nonce[..12] {
        return Err(Error::msg("unexpected nonce"));
    }
    let plaintext = open(construction, shared_key, &nonce, &response[header_len..])
        .map_err(|_| invalid_response())?;
    framing::unpad(&plaintext)
        .map(ToOwned::to_owned)
        .map_err(|e| Error::wrap(format!("removing packet padding: {e}"), e))
}

pub(crate) fn derive_shared_key(
    construction: Construction,
    secret: &[u8; KEY_LEN],
    public: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], Error> {
    let secret = StaticSecret::from(*secret);
    let raw = secret.diffie_hellman(&PublicKey::from(*public)).to_bytes();
    if raw.iter().all(|b| *b == 0) {
        return Err(Error::msg("weak public key"));
    }
    let key = GenericArray::<u8, U32>::clone_from_slice(&raw);
    let zero_nonce = GenericArray::<u8, U16>::default();
    let shared = match construction {
        Construction::XSalsa20Poly1305 => hsalsa::<U10>(&key, &zero_nonce),
        Construction::XChaCha20Poly1305 => hchacha::<U10>(&key, &zero_nonce),
    };
    Ok(shared.into())
}

fn seal(
    construction: Construction,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let key = Key::from_slice(key);
    let nonce = Nonce::from_slice(nonce);
    match construction {
        Construction::XSalsa20Poly1305 => XSalsa20Poly1305::new(key)
            .encrypt(nonce, plaintext)
            .map_err(|_| Error::msg("encryption failed")),
        Construction::XChaCha20Poly1305 => XChaCha20Poly1305::new(key)
            .encrypt(nonce, plaintext)
            .map_err(|_| Error::msg("encryption failed")),
    }
}

fn open(
    construction: Construction,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let key = Key::from_slice(key);
    let nonce = Nonce::from_slice(nonce);
    match construction {
        Construction::XSalsa20Poly1305 => XSalsa20Poly1305::new(key)
            .decrypt(nonce, ciphertext)
            .map_err(|_| Error::msg("decryption failed")),
        Construction::XChaCha20Poly1305 => XChaCha20Poly1305::new(key)
            .decrypt(nonce, ciphertext)
            .map_err(|_| Error::msg("decryption failed")),
    }
}

fn invalid_query() -> Error {
    Error::msg("dnscrypt query is invalid and cannot be decrypted")
}

fn invalid_response() -> Error {
    Error::msg("dnscrypt response is invalid and cannot be decrypted")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn query_response_roundtrip_both_constructions() {
        for construction in [
            Construction::XSalsa20Poly1305,
            Construction::XChaCha20Poly1305,
        ] {
            let client_secret = [0x23; 32];
            let client_public = PublicKey::from(&StaticSecret::from(client_secret)).to_bytes();
            let resolver_secret = [0x31; 32];
            let resolver_public = PublicKey::from(&StaticSecret::from(resolver_secret)).to_bytes();
            let packet = [0x46; 32];
            let (query, client_context) = encrypt_query(
                construction,
                b"test-onl",
                &client_secret,
                &client_public,
                &resolver_public,
                &packet,
            )
            .unwrap();
            let (decoded, server_context) =
                decrypt_query(construction, b"test-onl", &resolver_secret, &query).unwrap();
            assert_eq!(decoded, packet);
            let response = encrypt_response(construction, server_context, &packet).unwrap();
            assert_eq!(
                decrypt_response(
                    construction,
                    &client_context.shared_key,
                    &client_context.client_nonce,
                    &response
                )
                .unwrap(),
                packet
            );
        }
    }

    #[test]
    fn packet_rejects_bad_magic_and_nonce() {
        let mut response = vec![0; 8 + NONCE_LEN + AUTH_TAG_LEN + MIN_DNS_PACKET_SIZE];
        assert_eq!(
            decrypt_response(
                Construction::XSalsa20Poly1305,
                &[0; 32],
                &[0; 24],
                &response
            )
            .unwrap_err()
            .to_string(),
            "dnscrypt response contains invalid resolver magic"
        );
        response[..8].copy_from_slice(RESOLVER_MAGIC);
        response[8] = 1;
        assert_eq!(
            decrypt_response(
                Construction::XSalsa20Poly1305,
                &[0; 32],
                &[0; 24],
                &response
            )
            .unwrap_err()
            .to_string(),
            "unexpected nonce"
        );
        response[8] = 0;
        assert_eq!(
            decrypt_response(
                Construction::XSalsa20Poly1305,
                &[0; 32],
                &[0; 24],
                &response
            )
            .unwrap_err()
            .to_string(),
            "dnscrypt response is invalid and cannot be decrypted"
        );
    }

    #[test]
    fn tampered_response_is_rejected_for_both_constructions() {
        for construction in [
            Construction::XSalsa20Poly1305,
            Construction::XChaCha20Poly1305,
        ] {
            let context = QueryContext {
                client_nonce: [0x44; NONCE_LEN],
                shared_key: [0x31; KEY_LEN],
            };
            let mut response = encrypt_response(construction, context, &[0x55; 32]).unwrap();
            *response.last_mut().unwrap() ^= 1;

            assert_eq!(
                decrypt_response(
                    construction,
                    &context.shared_key,
                    &context.client_nonce,
                    &response,
                )
                .unwrap_err()
                .to_string(),
                "dnscrypt response is invalid and cannot be decrypted",
                "{construction:?}"
            );
        }
    }

    #[test]
    fn query_rejects_short_bad_magic_and_corrupt_ciphertext() {
        let secret = [0x31; 32];
        let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        assert_eq!(
            decrypt_query(
                Construction::XSalsa20Poly1305,
                b"test-onl",
                &secret,
                &[0; 84]
            )
            .unwrap_err()
            .to_string(),
            "dnscrypt query is invalid and cannot be decrypted"
        );
        let (mut encrypted, _) = encrypt_query(
            Construction::XSalsa20Poly1305,
            b"test-onl",
            &[0x23; 32],
            &PublicKey::from(&StaticSecret::from([0x23; 32])).to_bytes(),
            &public,
            &[0x44; 32],
        )
        .unwrap();
        encrypted[0] ^= 1;
        assert_eq!(
            decrypt_query(
                Construction::XSalsa20Poly1305,
                b"test-onl",
                &secret,
                &encrypted
            )
            .unwrap_err()
            .to_string(),
            "dnscrypt query contains invalid client magic"
        );
        encrypted[0] ^= 1;
        let last = encrypted.len() - 1;
        encrypted[last] ^= 1;
        assert_eq!(
            decrypt_query(
                Construction::XSalsa20Poly1305,
                b"test-onl",
                &secret,
                &encrypted
            )
            .unwrap_err()
            .to_string(),
            "dnscrypt query is invalid and cannot be decrypted"
        );
    }
}
