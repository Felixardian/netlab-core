use super::*;

#[test]
fn zstd_decode() {
    // Frame produced by `zstd -c` for the plaintext below.
    let frame: Vec<u8> = (0
        .."28b52ffd0458c500009068656c6c6f207a73746420776f726c642c2001000a9961836a434c".len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(
                &"28b52ffd0458c500009068656c6c6f207a73746420776f726c642c2001000a9961836a434c"
                    [i..i + 2],
                16,
            )
            .unwrap()
        })
        .collect();
    let decoded = decode_one_encoding(&frame, "zstd", 1 << 20).unwrap();
    assert_eq!(decoded, b"hello zstd world, hello zstd world");
}
