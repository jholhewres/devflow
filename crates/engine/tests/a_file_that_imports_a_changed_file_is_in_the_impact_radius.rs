//! Who imports a changed file is told with the line, and first the one that
//! calls the very function the change touched.

use std::collections::BTreeMap;

use devflow_engine::codemap::{entry, radius, section, Kind, Map};

fn map_of(files: &[(&str, &str)]) -> Map {
    let files = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), entry(path, "", text)))
        .collect();
    Map { version: 1, files }
}

#[test]
fn a_file_that_imports_a_changed_file_is_in_the_impact_radius() {
    let files = [
        ("src/db.js", "function find(id) {\n  return run(id);\n}\nfunction drop() {\n}\n"),
        ("src/api.js", "const { find } = require('./db');\napp.get('/users/:id', (req) => {\n  return find(req.params.id);\n});\n"),
        ("src/jobs.js", "const { drop } = require('./db');\ndrop();\n"),
        ("src/other.js", "const x = 1;\n"),
    ];
    let map = map_of(&files);
    let changed = BTreeMap::from([("src/db.js".to_owned(), vec![(2, 2)])]);
    let text_at = |file: &str| {
        let found = files.iter().find(|(path, _)| *path == file);
        found.map(|(_, text)| (*text).to_owned())
    };
    let radius = radius(&map, &changed, &text_at);
    let said: Vec<(Kind, &str, u64)> = radius
        .edges
        .iter()
        .map(|one| (one.kind, one.file.as_str(), one.line))
        .collect();
    assert_eq!(
        said,
        [
            (Kind::Calls, "src/api.js", 3),
            (Kind::Imports, "src/jobs.js", 1)
        ]
    );
    let told = section(&radius);
    assert!(
        told.contains("- `src/api.js:3` calls `find of src/db.js` (serves `GET /users/:id`)"),
        "{told}"
    );
    assert!(told.contains("not proof"), "{told}");
}
