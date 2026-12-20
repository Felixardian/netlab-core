use super::*;

fn response(rec_unix_secs: i64, xmt_unix_secs: i64) -> [u8; 48] {
    let mut packet = [0u8; 48];
    // Deliberately invalid per RFC 5905 (LI=3, mode=3,
    // stratum=0 kiss-of-death): upstream accepts it.
    packet[0] = 0b11_100_011;
    packet[1] = 0;
    for (at, secs) in [(32, rec_unix_secs), (40, xmt_unix_secs)] {
        let ntp_secs = (secs + 2_208_988_800) as u32;
        packet[at..at + 4].copy_from_slice(&ntp_secs.to_be_bytes());
    }
    packet
}

#[test]
fn request_header_and_transmit() {
    let packet = ntp_request_with_transmit([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(packet[0], 0b11_100_011);
    assert_eq!(&packet[40..48], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(packet[1..40].iter().all(|b| *b == 0));
}

#[test]
fn offset_formula_no_validation() {
    // Sent at unix 1000, received at 1002 (2s RTT); server
    // received at 1011 and transmitted at 1011 (server
    // clock 10s ahead, no server processing time):
    // offset = ((1011-1000) + (1011-1002)) / 2 = 10s.
    let sent = UNIX_EPOCH + Duration::from_secs(1000);
    let received = UNIX_EPOCH + Duration::from_secs(1002);
    let offset = ntp_clock_offset_nanos(&response(1011, 1011), sent, received).unwrap();
    assert_eq!(offset, 10_000_000_000);
    // Short packet is the only rejection.
    assert!(ntp_clock_offset_nanos(&[0u8; 47], sent, received).is_err());
}

#[test]
fn detour_resolve_locally_rule() {
    assert!(ntp_detour_resolves_locally("time.apple.com", Some("local")));
    assert!(!ntp_detour_resolves_locally("time.apple.com", None));
    assert!(!ntp_detour_resolves_locally("time.apple.com", Some("")));
    assert!(!ntp_detour_resolves_locally("127.0.0.1", Some("local")));
}

#[test]
fn ticker_grid_collapses_missed_ticks() {
    let interval = Duration::from_secs(10);
    // Sync for tick 1 finished at 15s: next is tick 2 (20s).
    assert_eq!(ntp_next_tick(1, Duration::from_secs(15), interval), 2);
    // Finished at 25s: tick 2 already due, fires now.
    assert_eq!(ntp_next_tick(1, Duration::from_secs(25), interval), 2);
    // Finished at 35s: ticks 2 and 3 missed, collapse to
    // one immediate sync (tick 3), then tick 4 at 40s.
    assert_eq!(ntp_next_tick(1, Duration::from_secs(35), interval), 3);
    assert_eq!(ntp_next_tick(3, Duration::from_secs(35), interval), 4);
}
#[test]
fn cache_file_flock_is_exclusive() {
    // bbolt lifetime flock: a second open of the same
    // path blocks (here: short timeout via try_flock
    // directly) until the holder drops.
    let dir = std::env::temp_dir().join(format!("netlab-flock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.db");
    let first = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .unwrap();
    assert!(super::try_flock(&first, Duration::from_millis(100)));
    let second = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(!super::try_flock(&second, Duration::from_millis(100)));
    drop(first);
    assert!(super::try_flock(&second, Duration::from_millis(100)));
    let _ = std::fs::remove_dir_all(&dir);
}
