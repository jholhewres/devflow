//! A threat model written as free text has none of the named sections, and
//! nothing of it is taken for the owner's word.

use devflow_engine::knowledge::{threat_model, told, Change, ThreatModel};

#[test]
fn a_free_text_threat_model_still_reads() {
    let text = "# Threat model\n\nAssets: tokens.\n\n## Trust boundaries\n- `src/api.rs`\n";
    assert_eq!(threat_model(text), ThreatModel::default());
    let change = Change {
        files: &[],
        diff: "",
        text_at: &|_| None,
        context: None,
        threat_model: Some(text),
    };
    assert_eq!(told(&change), None);

    let named =
        threat_model("# T\n### wanted:\n- IDOR\n\n## Not Wanted\n- self-XSS\n## Other\nfree\n");
    assert_eq!(
        (named.wanted.as_str(), named.not_wanted.as_str()),
        ("- IDOR", "- self-XSS")
    );
}
