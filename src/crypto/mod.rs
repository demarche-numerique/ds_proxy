mod decipher_type;
mod decoder;
mod encoder;
pub mod header;
mod header_decoder;

pub use self::decoder::decode;
pub use self::encoder::encode;
pub use self::header::Header;
pub use self::header_decoder::read_ds_header;

use actix_web::Error;
use actix_web::body::{BodyStream, EitherBody, MessageBody, SizedStream};
use actix_web::web::Bytes;
use decipher_type::DecipherType;
use futures::stream::Stream;
use header::*;
use libsodium_rs::crypto_secretstream::Key;
use libsodium_rs::crypto_secretstream::xchacha20poly1305::{ABYTES, HEADERBYTES};

pub fn encrypted_body(
    key: Key,
    key_id: u64,
    chunk_size: usize,
    clear_length: Option<usize>,
    input: impl Stream<Item = Result<Bytes, Error>> + 'static,
) -> Option<impl MessageBody> {
    let encrypted = encode(key, key_id, chunk_size, input);

    Some(match clear_length {
        Some(length) => EitherBody::left(SizedStream::new(
            encrypted_content_length(length, chunk_size)? as u64,
            encrypted,
        )),
        None => EitherBody::right(BodyStream::new(encrypted)),
    })
}

pub fn encrypted_content_length(clear_length: usize, chunk_size: usize) -> Option<usize> {
    if clear_length == 0 {
        return Some(0);
    }

    // Every chunk, including the last partial one, carries its own ABYTES tag.
    let tags = ABYTES.checked_mul(clear_length.div_ceil(chunk_size))?;
    (HEADER_V2_SIZE + HEADERBYTES)
        .checked_add(clear_length)?
        .checked_add(tags)
}

// None when the length cannot be the one of an object this format produces:
// too short for its headers or for the tag of its last chunk.
pub fn decrypted_content_length(encrypted_length: usize, decipher: DecipherType) -> Option<usize> {
    if encrypted_length == 0 {
        return Some(0);
    }

    match decipher {
        DecipherType::Encrypted {
            chunk_size,
            header_size,
            ..
        } => {
            // The inverse of encrypted_content_length: a body of n full chunks
            // plus an optional remainder holds exactly div_ceil tags, since a
            // remainder is shorter than a full chunk.
            let body = encrypted_length.checked_sub(header_size + HEADERBYTES)?;
            let tags = body.div_ceil(ABYTES.checked_add(chunk_size)?);
            body.checked_sub(ABYTES * tags)
        }

        DecipherType::Plaintext => Some(encrypted_length),
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::config::DEFAULT_CHUNK_SIZE;

    const MAX_CLEAR_LENGTH: usize = 1 << 28;

    // On the chunk size the proxy writes with: a symbolic one puts two
    // 64-bit divisions by an unknown out of the solver's reach.
    #[kani::proof]
    #[kani::solver(kissat)]
    fn the_length_announced_upstream_reads_back_as_the_clear_length() {
        let clear_length: usize = kani::any();
        kani::assume(clear_length <= MAX_CLEAR_LENGTH);

        if let Some(encrypted_length) = encrypted_content_length(clear_length, DEFAULT_CHUNK_SIZE) {
            let decipher = DecipherType::Encrypted {
                chunk_size: DEFAULT_CHUNK_SIZE,
                key_id: kani::any(),
                header_size: HEADER_V2_SIZE,
            };

            assert_eq!(
                decrypted_content_length(encrypted_length, decipher),
                Some(clear_length)
            );
        }
    }

    #[kani::proof]
    fn a_stored_length_never_decrypts_to_more_than_itself() {
        let encrypted_length: usize = kani::any();
        let decipher = DecipherType::Encrypted {
            chunk_size: kani::any(),
            key_id: kani::any(),
            header_size: if kani::any() {
                HEADER_SIZE
            } else {
                HEADER_V2_SIZE
            },
        };

        if let Some(clear_length) = decrypted_content_length(encrypted_length, decipher) {
            assert!(clear_length <= encrypted_length);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn decrypted_content_length_inverts_encrypted_content_length() {
        proptest!(|(clear_length in 0usize..100_000, chunk_size in 1usize..10_000)| {
            let encrypted_length = encrypted_content_length(clear_length, chunk_size).unwrap();

            prop_assert_eq!(
                Some(clear_length),
                decrypted_content_length(
                    encrypted_length,
                    DecipherType::Encrypted {
                        chunk_size,
                        key_id: 0,
                        header_size: HEADER_V2_SIZE,
                    },
                )
            );
        });
    }

    #[test]
    fn an_object_cut_inside_its_headers_or_a_tag_has_no_decrypted_length() {
        let decipher = DecipherType::Encrypted {
            chunk_size: 16,
            key_id: 0,
            header_size: HEADER_V2_SIZE,
        };

        assert_eq!(
            None,
            decrypted_content_length(HEADER_V2_SIZE + HEADERBYTES - 1, decipher)
        );
        assert_eq!(
            None,
            decrypted_content_length(HEADER_V2_SIZE + HEADERBYTES + ABYTES - 1, decipher)
        );
    }

    #[test]
    fn a_chunk_size_beyond_usize_has_no_decrypted_length() {
        let decipher = DecipherType::Encrypted {
            chunk_size: usize::MAX,
            key_id: 0,
            header_size: HEADER_V2_SIZE,
        };

        assert_eq!(None, decrypted_content_length(6353, decipher));
    }

    #[test]
    fn a_clear_length_whose_encryption_overflows_usize_has_no_encrypted_length() {
        assert_eq!(None, encrypted_content_length(usize::MAX, 16));
        assert_eq!(
            None,
            encrypted_content_length(usize::MAX - HEADER_V2_SIZE, usize::MAX)
        );
    }

    #[test]
    fn test_decrypt_content_length_from_0() {
        let original_length = 0;
        let chunk_size = 16;
        let encrypted_length = 0;

        let decrypted_length = decrypted_content_length(
            encrypted_length,
            DecipherType::Encrypted {
                chunk_size,
                key_id: 0,
                header_size: header::HEADER_SIZE,
            },
        );

        assert_eq!(Some(original_length), decrypted_length);
    }

    #[test]
    fn test_decrypt_content_length_without_remainder() {
        let original_length = 32;
        let chunk_size = 16;
        let nb_chunk = 32 / 16;
        let encrypted_length = HEADER_SIZE + HEADERBYTES + nb_chunk * (ABYTES + chunk_size);

        let decrypted_length = decrypted_content_length(
            encrypted_length,
            DecipherType::Encrypted {
                chunk_size,
                key_id: 0,
                header_size: header::HEADER_SIZE,
            },
        );

        assert_eq!(Some(original_length), decrypted_length);
    }

    #[test]
    fn test_decrypt_content_length_with_remainder() {
        let original_length = 33;
        let chunk_size = 16;
        let nb_chunk = 32 / 16;
        let encrypted_length =
            HEADER_SIZE + HEADERBYTES + nb_chunk * (ABYTES + chunk_size) + (ABYTES + 1);

        let decrypted_length = decrypted_content_length(
            encrypted_length,
            DecipherType::Encrypted {
                chunk_size,
                key_id: 0,
                header_size: header::HEADER_SIZE,
            },
        );

        assert_eq!(Some(original_length), decrypted_length);
    }

    #[test]
    fn test_decrypt_content_length_with_another_exemple() {
        let original_length = 5882;
        let encrypted_length = 6345;

        let decrypted_length = decrypted_content_length(
            encrypted_length,
            DecipherType::Encrypted {
                chunk_size: 256,
                key_id: 0,
                header_size: header::HEADER_SIZE,
            },
        );

        assert_eq!(Some(original_length), decrypted_length);
    }

    #[test]
    fn test_encrypted_content_length_from_0() {
        let original_length = 0;
        let chunk_size = 16;
        let encrypted_length = 0;

        assert_eq!(
            Some(encrypted_length),
            encrypted_content_length(original_length, chunk_size)
        );
    }

    #[test]
    fn test_encrypted_content_length_without_remainder() {
        let original_length = 32;
        let chunk_size = 16;
        let nb_chunk = 32 / 16;
        let encrypted_length = HEADER_V2_SIZE + HEADERBYTES + nb_chunk * (ABYTES + chunk_size);

        assert_eq!(
            Some(encrypted_length),
            encrypted_content_length(original_length, chunk_size)
        );
    }

    #[test]
    fn test_encrypted_content_length_with_remainder() {
        let original_length = 33;
        let chunk_size = 16;
        let nb_chunk = 32 / 16;
        let encrypted_length =
            HEADER_V2_SIZE + HEADERBYTES + nb_chunk * (ABYTES + chunk_size) + (ABYTES + 1);

        assert_eq!(
            Some(encrypted_length),
            encrypted_content_length(original_length, chunk_size)
        );
    }

    #[test]
    fn test_encrypted_content_length_with_another_exemple() {
        let original_length = 5882;
        let encrypted_length = 6353;
        let chunk_size = 256;

        assert_eq!(
            Some(encrypted_length),
            encrypted_content_length(original_length, chunk_size)
        );
    }
}
