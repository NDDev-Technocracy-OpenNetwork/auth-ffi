//! The whole set of test tokens, policies and key sets through the C ABI, and garbage.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::sync::OnceLock;

use oxi_auth_verify::*;

/// Files written by `auth-vectors --live`.
fn live() -> &'static (String, String) {
    static LIVE: OnceLock<(String, String)> = OnceLock::new();
    LIVE.get_or_init(|| {
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("live-vectors");
        let status = Command::new(env!("CARGO"))
            .args([
                "run",
                "--quiet",
                "--locked",
                "-p",
                "auth-vectors",
                "--",
                "--live",
            ])
            .arg(&directory)
            .status()
            .expect("cargo runs");
        assert!(status.success());
        let read = |name| fs::read_to_string(directory.join(name)).expect("just written");
        (read("policies.tsv"), read("tokens.tsv"))
    })
}

fn open(policy: &[u8]) -> (i32, u64) {
    let mut handle = 99;
    let status = unsafe { oxi_auth_verify_v1_open(policy.as_ptr(), policy.len(), &raw mut handle) };
    (status, handle)
}

/// Status, reason and answer. Checks the promises about `written` and the buffer on the way.
fn verify(handle: u64, token: &[u8]) -> (i32, i32, Vec<u8>) {
    let mut out = vec![0xaa; OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES];
    let (mut written, mut reason) = (77, 77);
    let status = unsafe {
        oxi_auth_verify_v1_verify_with_reason(
            handle,
            token.as_ptr(),
            token.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut written,
            &raw mut reason,
        )
    };
    assert!(out[written..].iter().all(|byte| *byte == 0xaa));
    assert_eq!(status == OXI_AUTH_VERIFY_STATUS_OK, written > 0);
    assert_eq!(status == OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN, reason != 0);
    out.truncate(written);
    (status, reason, out)
}

fn name(reason: i32) -> &'static str {
    unsafe { CStr::from_ptr(oxi_auth_verify_v1_reason_name(reason)) }
        .to_str()
        .expect("ASCII")
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn lines(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines().map(|line| line.split('\t').collect())
}

#[test]
fn every_policy_and_token_gives_the_expected_answer() {
    let (policies, tokens) = live();
    let mut handles = BTreeMap::new();
    for line in lines(policies) {
        let [name, expected, policy] = line[..] else {
            panic!("three columns")
        };
        let (status, handle) = open(policy.as_bytes());
        if expected == "opens" {
            assert_eq!(status, OXI_AUTH_VERIFY_STATUS_OK, "{name}");
            handles.insert(name, handle);
        } else {
            assert_eq!(
                (status, handle),
                (OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT, 0),
                "{name}"
            );
        }
    }
    let mut count = 0;
    for line in lines(tokens) {
        let [case, policy, outcome, token, expected] = line[..] else {
            panic!("five columns")
        };
        let (handle, token) = (handles[policy], unhex(token));
        let (status, reason, answer) = verify(handle, &token);
        if outcome == "accepted" {
            assert_eq!(status, OXI_AUTH_VERIFY_STATUS_OK, "{case}: {}", name(reason));
        } else {
            assert_eq!(
                (status, name(reason)),
                (OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN, outcome),
                "{case}"
            );
        }
        assert_eq!(
            String::from_utf8(answer).expect("UTF-8"),
            expected,
            "{case}"
        );

        // The older function gives the same status.
        let mut written = 0;
        let plain = unsafe {
            oxi_auth_verify_v1_verify(
                handle,
                token.as_ptr(),
                token.len(),
                ptr::null_mut(),
                0,
                &raw mut written,
            )
        };
        let size_only = if outcome == "accepted" {
            OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL
        } else {
            status
        };
        assert_eq!((plain, written), (size_only, expected.len()), "{case}");
        count += 1;
    }
    assert!(count > 300);
    for handle in handles.into_values() {
        assert_eq!(oxi_auth_verify_v1_close(handle), OXI_AUTH_VERIFY_STATUS_OK);
    }
}

#[test]
fn garbage_does_not_crash() {
    let (policies, tokens) = live();
    let policy = policies
        .lines()
        .next()
        .and_then(|line| line.rsplit('\t').next())
        .expect("a policy");
    let (status, handle) = open(policy.as_bytes());
    assert_eq!(status, OXI_AUTH_VERIFY_STATUS_OK);
    let tokens: Vec<Vec<u8>> = lines(tokens).map(|line| unhex(line[3])).collect();

    let mut state = 20_261_222u64;
    let mut random = |limit: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(state >> 33).expect("31 bits") % limit
    };
    let mut damage = |bytes: &mut Vec<u8>| {
        for _ in 0..=random(4) {
            let at = random(bytes.len() + 1);
            let byte = random(256).to_le_bytes()[0];
            match (random(3), at < bytes.len()) {
                (0, true) => bytes[at] = byte,
                (1, true) => drop(bytes.remove(at)),
                _ => bytes.insert(at, byte),
            }
        }
        random(tokens.len())
    };
    let mut next = 0;
    for _ in 0..20_000 {
        let mut token = tokens[next].clone();
        next = damage(&mut token);
        let (status, ..) = verify(handle, &token);
        let known = status == OXI_AUTH_VERIFY_STATUS_OK && tokens.contains(&token);
        assert!(known || status == OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN);
    }
    for _ in 0..5_000 {
        let mut policy = policy.as_bytes().to_vec();
        damage(&mut policy);
        let (status, handle) = open(&policy);
        if status == OXI_AUTH_VERIFY_STATUS_OK {
            assert_eq!(oxi_auth_verify_v1_close(handle), OXI_AUTH_VERIFY_STATUS_OK);
        } else {
            assert_eq!((status, handle), (OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT, 0));
        }
    }
    assert_eq!(oxi_auth_verify_v1_close(handle), OXI_AUTH_VERIFY_STATUS_OK);
}

#[test]
fn an_empty_or_very_long_token_is_the_fault_of_its_sender() {
    let policy = live()
        .0
        .lines()
        .next()
        .and_then(|line| line.rsplit('\t').next())
        .expect("a policy");
    let (_, handle) = open(policy.as_bytes());
    for token in [vec![], vec![b'a'; 8193], vec![b'a'; 1_000_000]] {
        let (status, reason, _) = verify(handle, &token);
        assert_eq!(
            (status, reason),
            (
                OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN,
                OXI_AUTH_VERIFY_REASON_TOKEN_SIZE
            )
        );
    }
    let (mut written, mut reason) = (77, 77);
    let (null, none) = (ptr::null(), ptr::null_mut());
    unsafe {
        let status = oxi_auth_verify_v1_verify_with_reason(
            handle,
            null,
            0,
            none,
            0,
            &raw mut written,
            &raw mut reason,
        );
        assert_eq!(
            (status, reason),
            (
                OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN,
                OXI_AUTH_VERIFY_REASON_TOKEN_SIZE
            )
        );
        let status = oxi_auth_verify_v1_verify_with_reason(
            handle,
            null,
            5,
            none,
            0,
            &raw mut written,
            &raw mut reason,
        );
        assert_eq!(
            (status, written, reason),
            (OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT, 0, 0)
        );
        written = 77;
        let status = oxi_auth_verify_v1_verify_with_reason(
            handle,
            null,
            0,
            none,
            0,
            &raw mut written,
            ptr::null_mut(),
        );
        assert_eq!((status, written), (OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT, 0));
    }
    assert_eq!(oxi_auth_verify_v1_close(handle), OXI_AUTH_VERIFY_STATUS_OK);
    let (status, reason, _) = verify(handle, b"a.b.c");
    assert_eq!((status, reason), (OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE, 0));
    assert_eq!(
        (name(0), name(-1), name(573)),
        ("none", "unknown", "expired")
    );
}
