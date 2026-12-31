use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tailscale-slice"))
        .env_remove(concat!("TS_", "AUTH", "_", "KEY"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn default_and_explicit_mock_use_the_in_memory_pair() {
    for args in [&[][..], &["--mock"]] {
        let output = run(args);
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(
            output
                .stdout
                .starts_with(b"MOCK in-memory TCP + UDP passed")
        );
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn no_implicit_live_or_enrollment_arguments() {
    for args in [&["--live"][..], &["--live", "unexpected"], &["--other"]] {
        let output = run(args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("unexpected"));
    }
}

#[test]
fn missing_enrollment_fails_before_registration() {
    let output = run(&["--live"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stderr, b"enrollment material FAIL\n");
    assert!(output.stdout.is_empty());
}
