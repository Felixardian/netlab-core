#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = option::parse(s);
        let _ = option::check_fragment(s);
        let _ = option::strip_json_comments(s);
    }
    let _ = option::parse_plain_rule_set(data);
});
