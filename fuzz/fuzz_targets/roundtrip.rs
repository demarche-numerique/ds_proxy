#![no_main]

use actix_web::web::Bytes;
use ds_proxy::crypto::{
    decode, decrypted_content_length, encode, encrypted_content_length, read_ds_header,
};
use ds_proxy::keyring::Keyring;
use ds_proxy_fuzz::pieces;
use futures::TryStreamExt;
use futures::executor::block_on;
use libfuzzer_sys::fuzz_target;
use libsodium_rs::crypto_secretstream::Key;
use std::collections::HashMap;

// What goes in comes out, whatever the chunk size and however the bytes
// arrive, and both lengths are the ones announced.
fuzz_target!(|data: &[u8]| {
    let [chunk_size, upload_piece, download_piece, clear @ ..] = data else {
        return;
    };
    let chunk_size = *chunk_size as usize + 1;
    let key = Key::from_bytes(&[7; 32]).unwrap();
    let keyring = Keyring::new(HashMap::from([(1, key.clone())]));

    let upload = pieces(clear, *upload_piece as usize + 1);
    let encrypted: Vec<Bytes> = block_on(encode(key, 1, chunk_size, upload).try_collect()).unwrap();
    let encrypted = encrypted.concat();
    assert_eq!(
        encrypted_content_length(clear.len(), chunk_size),
        Some(encrypted.len())
    );

    let mut download = pieces(&encrypted, *download_piece as usize + 1);
    let (decipher_type, buffer) = block_on(read_ds_header(&mut download));
    assert_eq!(
        decrypted_content_length(encrypted.len(), decipher_type),
        Some(clear.len())
    );

    let decrypted: Vec<Bytes> =
        block_on(decode(keyring, download, decipher_type, buffer).try_collect()).unwrap();
    assert_eq!(decrypted.concat(), clear);
});
