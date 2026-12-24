//! An import that names no file of the repository, or that two files could
//! be, ties nothing.

use std::collections::BTreeMap;

use devflow_engine::codemap::{entry, radius, section, Map};

fn map_of(files: &[(&str, &str)]) -> Map {
    let files = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), entry(path, "", text)))
        .collect();
    Map { version: 1, files }
}

#[test]
fn an_edge_the_map_cannot_resolve_is_never_guessed() {
    let map = map_of(&[
        ("run.py", "import models\nimport requests\n"),
        ("a/models.py", "def load():\n    pass\n"),
        ("b/models.py", "def load():\n    pass\n"),
        (
            "web/a.ts",
            "import db from 'db';\nimport up from '../../../db';\n",
        ),
        ("db.ts", ""),
    ]);
    let changed =
        ["a/models.py", "b/models.py", "db.ts"].map(|file| (file.to_owned(), vec![(1, 1)]));
    let radius = radius(&map, &BTreeMap::from(changed), &|_| None);
    assert_eq!(radius.edges, []);
    assert_eq!(section(&radius), "");
}
