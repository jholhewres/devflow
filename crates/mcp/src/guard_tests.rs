use super::*;

fn loosened(confirmed: bool) -> Loosened {
    Loosened {
        base: "0123456789abcdef0123".to_owned(),
        what: vec!["review.block_on no longer holds on high".to_owned()],
        digest: "sha256:x".to_owned(),
        confirmed,
        left_out: 0,
    }
}

#[test]
fn an_unconfirmed_loosening_holds_and_names_the_command() {
    let hold = loosened(false).hold("7").expect("held");
    assert!(hold.contains("(review.block_on no longer holds on high)"));
    assert!(hold.contains("`devflow config confirm 7` on a terminal"));
    assert!(hold.contains("as 0123456789ab has them"));
}

#[test]
fn a_confirmed_loosening_holds_nothing() {
    assert_eq!(loosened(true).hold("7"), None);
}

#[test]
fn past_the_most_said_the_rest_are_counted() {
    let what: Vec<String> = (0..MOST_SAID + 2).map(|at| format!("w{at}")).collect();
    assert_eq!(said(&what), "w0; w1; w2; w3; w4; and 2 more");
    assert_eq!(said(&what[..2]), "w0; w1");
}

#[test]
fn a_confirmation_is_kept_for_its_digest_only() {
    let dir = tempfile::tempdir().expect("dir");
    let consent = Consent::at(&dir.path().join("consent"));
    let root = dir.path();
    assert!(!consent.loosening_confirmed(root, "1", "sha256:a"));
    consent
        .confirm_loosening(root, "1", "sha256:a")
        .expect("kept");
    assert!(consent.loosening_confirmed(root, "1", "sha256:a"));
    assert!(!consent.loosening_confirmed(root, "1", "sha256:b"));
    assert!(!consent.loosening_confirmed(root, "2", "sha256:a"));
}
