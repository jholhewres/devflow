use super::*;

#[test]
fn every_note_has_its_paths_its_words_and_a_size_that_fits() {
    for (name, text) in FAMILIES {
        assert!(text.contains("Cloudflare, Inc., MIT License"), "{name}");
        let head: Vec<&str> = text.lines().skip_while(|l| !l.starts_with("# ")).collect();
        let (keys, _) = opened(&head[1..]);
        assert_eq!(keys.len(), 2, "{name}: {keys:?}");
        for one in sections(text) {
            assert!(!one.list("Words").is_empty(), "{name}: {}", one.title);
            assert!(one.body.len() < MOST_NOTES / 2, "{name}: {}", one.title);
        }
    }
    assert!(FRAMEWORKS.contains("Cloudflare, Inc., MIT License"));
    for one in sections(FRAMEWORKS) {
        assert!(!one.list("Files").is_empty(), "{}", one.title);
        assert!(
            one.body.len() < MOST_FRAMEWORK,
            "{}: {}",
            one.title,
            one.body.len()
        );
    }
}

#[test]
fn a_word_is_said_from_the_start_of_one_of_its_parts() {
    assert_eq!(snake("redirectUri"), "redirect_uri");
    assert_eq!(snake("set-cookie"), "set_cookie");
    assert_eq!(snake("API_KEY"), "api_key");
    assert!(says("my_api_key", "api_key") && says("sessions", "session"));
    assert!(!says("obsession", "session"));
}
