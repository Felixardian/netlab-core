#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = sing_box_option::parse(s);
        let _ = sing_box_option::check_fragment(s);
        let _ = sing_box_option::strip_json_comments(s);
    }
    let _ = sing_box_option::parse_plain_rule_set(data);
});
