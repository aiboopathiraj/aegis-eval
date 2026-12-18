"""Quickstart example demonstrating aegis-eval guardrails and batch evals from Python."""

import aegis_eval


def main() -> None:
    engine = aegis_eval.GuardrailEngine(redaction_mode="placeholder", block_on_severity="high")
    report = engine.check("Reach alice@acme.io using key sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456")
    print("Blocked:", report["blocked"])
    print("Sanitized:", report["sanitized_text"])

    vault = aegis_eval.RedactionVault()
    redacted = vault.redact("Send update to alice@acme.io")
    print("Vaulted:", redacted["text"])
    print("Restored:", vault.restore("Replied to <<AEGIS_EMAIL_1>>"))

    batch = aegis_eval.evaluate_batch(
        [
            {"id": "1", "predicted": "Paris", "expected": "paris", "mode": "normalized"},
            {
                "id": "2",
                "predicted": '```json\n{"ok": true}\n```',
                "expected": '{"ok": true}',
                "mode": "json",
            },
        ]
    )
    print("Batch pass rate:", batch["pass_rate"])


if __name__ == "__main__":
    main()
