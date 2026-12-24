//! The notes a change gets are chosen from its paths and words, with the
//! defaults of the framework its files use.

use devflow_engine::knowledge::{told, Change};

const DIFF: &str = "diff --git a/src/auth/jwt.js b/src/auth/jwt.js\n--- a/src/auth/jwt.js\n+++ b/src/auth/jwt.js\n@@ -1,1 +1,2 @@\n const jwt = require('jsonwebtoken');\n+const claims = jwt.decode(token, { issuer, audience });\n";

#[test]
fn a_change_to_a_jwt_file_gets_the_web_and_auth_pack() {
    let files = vec!["src/auth/jwt.js".to_owned()];
    let told = told(&Change {
        files: &files,
        diff: DIFF,
        text_at: &|_| Some("const app = express();\n".to_owned()),
        context: None,
        threat_model: None,
    })
    .expect("told");
    assert_eq!(
        told.chosen.first().map(String::as_str),
        Some("web-and-auth: Federated-identity"),
        "{:?}",
        told.chosen
    );
    assert!(told.chosen.contains(&"framework: Express".to_owned()));
    assert!(told.text.contains("### Federated-identity"));
    assert_eq!(told.record()["file"], "knowledge.md");
}
