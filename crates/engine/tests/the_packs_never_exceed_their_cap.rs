//! However much a change calls for, each part of what the reader is told
//! stays under its cap, and no piece is cut.

use devflow_engine::knowledge::{
    told, Change, MOST_CONTEXT, MOST_FRAMEWORK, MOST_NOTES, MOST_OWNED,
};

#[test]
fn the_packs_never_exceed_their_cap() {
    let files: Vec<String> = [
        "src/auth/session.ts",
        "deploy/k8s/pod.yaml",
        "api/rpc.proto",
        "native/ffi.c",
        "ui/page.tsx",
        "src/llm/prompt.ts",
    ]
    .map(str::to_owned)
    .to_vec();
    let words = "session cookie csrf oauth jwt mfa api_key tenant export backup grpc queue webhook regex retries prompt tool_call bucket iam unsafe memcpy innerHTML postMessage cache origin proxy";
    let diff = format!("+++ b/src/auth/session.ts\n+{words}\n+{words}\n");
    let topic = |at: usize| format!("## Topic {at}\nSignals: session\n- {}\n", "x".repeat(700));
    let context: String = (0..9).map(topic).collect();
    let model = format!(
        "## Wanted\n{}\n## Not wanted\n{}\n",
        "w".repeat(2000),
        "n".repeat(2000)
    );
    let told = told(&Change {
        files: &files,
        diff: &diff,
        text_at: &|_| Some("express() DurableObject idFromName".to_owned()),
        context: Some(&context),
        threat_model: Some(&model),
    })
    .expect("told");
    // The parts' own headings are the rest.
    let most = MOST_NOTES + MOST_FRAMEWORK + MOST_CONTEXT + MOST_OWNED + 512;
    assert!(told.text.len() <= most, "{}", told.text.len());
    let from = |what: &str| {
        told.chosen
            .iter()
            .filter(|one| one.starts_with(what))
            .count()
    };
    assert_eq!((from("context: "), from("framework: ")), (2, 1));
    assert_eq!(
        from("threat model: "),
        1,
        "a section that does not fit is left out whole"
    );
    let families: std::collections::BTreeSet<&str> = told
        .chosen
        .iter()
        .filter_map(|one| one.split_once(": "))
        .map(|(family, _)| family)
        .filter(|family| !["context", "framework", "threat model"].contains(family))
        .collect();
    assert!((1..=3).contains(&families.len()), "{families:?}");
}
