//! A map kept from one review to the next reads again only the files whose
//! blob changed, and drops those the commit has no more.

use std::cell::RefCell;

use devflow_engine::codemap::{updated, Blob, Map};

fn blob(path: &str, id: &str) -> Blob {
    Blob {
        path: path.to_owned(),
        id: id.to_owned(),
        bytes: 10,
    }
}

#[test]
fn the_code_map_is_rebuilt_only_for_changed_files() {
    let asked = RefCell::new(Vec::new());
    let texts = |wanted: &[&Blob]| {
        let paths = wanted.iter().map(|one| one.path.clone());
        asked.borrow_mut().push(paths.collect::<Vec<_>>());
        Ok(vec![Some("def a():\n".to_owned()); wanted.len()])
    };
    let mut map = Map::default();
    let first = [
        blob("a.py", "1"),
        blob("b.py", "1"),
        blob("c.py", "1"),
        blob("logo.png", "1"),
    ];
    assert_eq!(updated(&mut map, &first, &texts), Ok(3));
    let second = [blob("a.py", "1"), blob("b.py", "2")];
    assert_eq!(updated(&mut map, &second, &texts), Ok(1));
    assert_eq!(updated(&mut map, &second, &texts), Ok(0));
    assert_eq!(
        *asked.borrow(),
        [vec!["a.py", "b.py", "c.py"], vec!["b.py"]]
    );
    assert_eq!(map.files.keys().collect::<Vec<_>>(), ["a.py", "b.py"]);
}
