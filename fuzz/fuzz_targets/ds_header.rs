#![no_main]

use ds_proxy::crypto::{decrypted_content_length, read_ds_header};
use ds_proxy_fuzz::pieces;
use futures::executor::block_on;
use libfuzzer_sys::fuzz_target;

// Any stored object, however short or cut, gets no decrypted length or one
// that fits in it.
fuzz_target!(|data: &[u8]| {
    let Some((piece_size, object)) = data.split_first() else {
        return;
    };

    let mut input = pieces(object, *piece_size as usize + 1);
    let (decipher_type, _) = block_on(read_ds_header(&mut input));

    if let Some(length) = decrypted_content_length(object.len(), decipher_type) {
        assert!(length <= object.len());
    }
});
