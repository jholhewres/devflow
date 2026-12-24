use super::*;

fn map_of(files: &[(&str, &str)]) -> Map {
    Map {
        version: VERSION,
        files: files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), entry(path, "", text)))
            .collect(),
    }
}

/// What the first import of the first file names.
fn first(files: &[(&str, &str)]) -> Vec<String> {
    let map = map_of(files);
    let (path, _) = files[0];
    map.files[path]
        .imports
        .iter()
        .flat_map(|one| map.resolved(path, &one.word))
        .collect()
}

#[test]
fn each_language_names_the_file_it_imports() {
    for (what, files, wanted) in [
        (
            "script",
            vec![
                ("src/a.ts", "import { b } from './lib/b.js';"),
                ("src/lib/b.ts", ""),
            ],
            "src/lib/b.ts",
        ),
        (
            "script, over lines",
            vec![
                ("src/a.ts", "import {\n  b,\n} from '../b';"),
                ("b/index.ts", ""),
            ],
            "b/index.ts",
        ),
        (
            "require",
            vec![("a.js", "const b = require('./b');"), ("b.js", "")],
            "b.js",
        ),
        (
            "python",
            vec![
                ("app/views.py", "from .models import User"),
                ("app/models.py", ""),
            ],
            "app/models.py",
        ),
        (
            "python, absolute",
            vec![
                ("run.py", "import app.models as m"),
                ("src/app/models.py", ""),
            ],
            "src/app/models.py",
        ),
        (
            "go",
            vec![
                (
                    "cmd/main.go",
                    "import (\n\t\"fmt\"\n\tdb \"example.test/x/store\"\n)",
                ),
                ("go.mod", "module example.test/x\n"),
                ("store/db.go", ""),
                ("store/db_test.go", ""),
            ],
            "store/db.go",
        ),
        (
            "rust",
            vec![
                ("src/main.rs", "use crate::store::open;"),
                ("src/store.rs", ""),
            ],
            "src/store.rs",
        ),
        (
            "rust mod",
            vec![("src/lib.rs", "pub mod store;"), ("src/store/mod.rs", "")],
            "src/store/mod.rs",
        ),
        (
            "php",
            vec![
                ("app/a.php", "use App\\Models\\User;"),
                ("app/Models/User.php", ""),
            ],
            "app/Models/User.php",
        ),
        (
            "ruby",
            vec![("lib/a.rb", "require_relative 'b'"), ("lib/b.rb", "")],
            "lib/b.rb",
        ),
        (
            "java",
            vec![("src/x/A.java", "import x.y.B;"), ("src/x/y/B.java", "")],
            "src/x/y/B.java",
        ),
        (
            "c",
            vec![("src/a.c", "#include \"b.h\""), ("src/b.h", "")],
            "src/b.h",
        ),
    ] {
        assert_eq!(first(&files), [wanted], "{what}");
    }
}

#[test]
fn a_file_says_its_functions_and_its_routes() {
    let js = entry("a.ts", "", "export async function load(id) {}\nconst save = async (x) => {\napp.get('/users/:id', load);\ncache.get('/not/a/route');\n");
    let names: Vec<&str> = js.defines.iter().map(|one| one.word.as_str()).collect();
    assert_eq!(names, ["load", "save"]);
    assert_eq!(
        js.routes,
        [Said {
            word: "GET /users/:id".to_owned(),
            line: 3
        }]
    );
    let go = entry("a.go", "", "func (s *Store) Open(id string) error {\n");
    assert_eq!(go.defines[0].word, "Open");
    let py = entry("a.py", "", "@app.post(\"/pay\")\ndef pay():\n");
    assert_eq!(
        (py.routes[0].word.as_str(), py.defines[0].line),
        ("POST /pay", 2)
    );
}

/// A map read from a commit is kept under its home, and a blob asked of git
/// comes back whole, an empty one and one past a pipe's size included.
#[test]
fn a_commits_map_is_kept_and_read_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (root, home) = (dir.path().join("repo"), dir.path().join("home"));
    for folder in [&root, &home] {
        std::fs::create_dir_all(folder).expect("folder");
    }
    let git_in = |args: &[&str]| {
        let done = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&root)
            .output()
            .expect("git");
        assert!(done.status.success(), "git {args:?}");
        String::from_utf8_lossy(&done.stdout).trim().to_owned()
    };
    let big = format!("{}def last():\n    pass\n", "x = 1\n".repeat(30_000));
    for (name, text) in [("a.py", "import b\n"), ("b.py", big.as_str()), ("c.py", "")] {
        std::fs::write(root.join(name), text).expect("file");
    }
    std::fs::write(root.join("d.py"), [0xff, 0xfe, b'\n']).expect("file");
    git_in(&["init", "-q"]);
    git_in(&["add", "-A"]);
    git_in(&["commit", "-q", "-m", "files"]);
    let head = git_in(&["rev-parse", "HEAD"]);
    let map = at(&root, &head, Some(&home)).expect("map");
    assert_eq!(
        map.files.keys().collect::<Vec<_>>(),
        ["a.py", "b.py", "c.py"]
    );
    assert_eq!(map.files["b.py"].defines[0].line, 30_001);
    assert_eq!(map.resolved("a.py", "b"), ["b.py"]);
    let kept = std::fs::read_to_string(home.join("codemap/map.json")).expect("kept");
    assert_eq!(serde_json::from_str::<Map>(&kept).ok(), Some(map.clone()));
    assert_eq!(at(&root, &head, Some(&home)), Ok(map));
}
