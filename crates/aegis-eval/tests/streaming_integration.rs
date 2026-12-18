use aegis_eval::guardrails::{
    redact_text, Detector, RedactionMode, RedactionVault, StreamingRedactor, StreamingRestorer,
};
use proptest::prelude::*;

#[test]
fn streaming_redactor_handles_split_secrets_and_pem_blocks() {
    let detector = Detector::default();
    let full = concat!(
        "Start prefix text before any secrets appear in the output stream. ",
        "User email is alice.wonder@example.org and API key is sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456. ",
        "Also -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY----- ",
        "End of message."
    );

    let expected = redact_text(&detector, full, RedactionMode::Placeholder).text;

    // Test tiny 5-byte chunks (guaranteed to cut across secrets, UTF-8 boundaries, and PEM headers).
    let mut stream =
        StreamingRedactor::new(detector.clone(), RedactionMode::Placeholder).with_holdback(64);
    let mut emitted = String::new();
    for chunk in full.as_bytes().chunks(5) {
        let s = std::str::from_utf8(chunk).expect("ASCII test input");
        emitted.push_str(&stream.push(s));
    }
    emitted.push_str(&stream.finish());

    assert_eq!(emitted, expected);
    assert_eq!(stream.findings().len(), 3);
}

#[test]
fn streaming_restorer_rehydrates_split_vault_tokens() {
    let detector = Detector::default();
    let mut vault = RedactionVault::new();
    let prompt = "Contact alice@acme.org and bob@acme.org.";
    let redacted = vault.redact(&detector, prompt).text;
    assert_eq!(redacted, "Contact <<AEGIS_EMAIL_1>> and <<AEGIS_EMAIL_2>>.");

    // Split right inside `<<AEGIS_EMAIL_1>>` and `<<AEGIS_EMAIL_2>>`.
    let chunks = [
        "Hi <",
        "<AEG",
        "IS_EMAIL_1>",
        "> and <<AEGIS_",
        "EMAIL_2>>!",
    ];
    let mut restorer = StreamingRestorer::new(vault);
    let mut output = String::new();
    for c in chunks {
        output.push_str(&restorer.push(c));
    }
    output.push_str(&restorer.finish());

    assert_eq!(output, "Hi alice@acme.org and bob@acme.org!");
}

proptest! {
    #[test]
    fn streaming_redactor_matches_batch_across_arbitrary_utf8_splits(
        prefix in "[a-zA-Z0-9 .,]{0,80}",
        email in "[a-z]{3,8}@[a-z]{3,8}\\.com",
        suffix in "[a-zA-Z0-9 .,🚀é]{0,80}",
        split_size in 1usize..24usize,
    ) {
        let full = format!("{prefix} {email} {suffix}");
        let detector = Detector::default();
        let expected = redact_text(&detector, &full, RedactionMode::Placeholder).text;

        let mut stream = StreamingRedactor::new(detector, RedactionMode::Placeholder)
            .with_holdback(64);
        let mut actual = String::new();
        let mut buf = String::new();
        for ch in full.chars() {
            buf.push(ch);
            if buf.chars().count() >= split_size {
                actual.push_str(&stream.push(&buf));
                buf.clear();
            }
        }
        if !buf.is_empty() {
            actual.push_str(&stream.push(&buf));
        }
        actual.push_str(&stream.finish());

        prop_assert_eq!(actual, expected);
    }
}
