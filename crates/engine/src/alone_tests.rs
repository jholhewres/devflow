use super::*;

#[test]
fn a_command_that_runs_a_whole_file_is_narrowed_to_the_control() {
    for (command, name, narrowed, filter) in [
        (
            "npx jest \"$DEVFLOW_EXPLOIT\"",
            "pages › keeps a page (5 MB)",
            "npx jest \"$DEVFLOW_EXPLOIT\" -t \"$DEVFLOW_EXPLOIT_TEST\"",
            "pages keeps a page \\(5 MB\\)$",
        ),
        (
            "pnpm exec vitest run \"$DEVFLOW_EXPLOIT\" --no-color",
            "owner cookie",
            "pnpm exec vitest run \"$DEVFLOW_EXPLOIT\" -t \"$DEVFLOW_EXPLOIT_TEST\" --no-color",
            "owner cookie$",
        ),
        (
            "uv run python -m pytest \"$DEVFLOW_EXPLOIT\"",
            "tests/test_x.py::TestOwner::test_owner[a]",
            "uv run python -m pytest \"$DEVFLOW_EXPLOIT\" -k \"$DEVFLOW_EXPLOIT_TEST\"",
            "test_owner",
        ),
        (
            "vendor/bin/phpunit \"$DEVFLOW_EXPLOIT\"",
            "CookieTest::testOwner",
            "vendor/bin/phpunit \"$DEVFLOW_EXPLOIT\" --filter \"$DEVFLOW_EXPLOIT_TEST\"",
            "testOwner( |$)",
        ),
    ] {
        assert_eq!(of(command, name), (narrowed.to_owned(), filter.to_owned()));
    }
}

#[test]
fn a_command_devflow_cannot_narrow_is_run_as_it_is() {
    for command in [
        crate::detect::GO_EXPLOIT,
        "npx jest \"$DEVFLOW_EXPLOIT\" -t \"$DEVFLOW_EXPLOIT_TEST\"",
        "npm test -- \"$DEVFLOW_EXPLOIT\"",
        "sh \"$DEVFLOW_EXPLOIT\"",
    ] {
        assert_eq!(
            of(command, "owner"),
            (command.to_owned(), "owner".to_owned())
        );
    }
}

#[test]
fn a_bun_control_is_picked_by_its_name_whatever_its_command_does_first() {
    for command in [crate::detect::BUN_EXPLOIT, "bun test \"$DEVFLOW_EXPLOIT\""] {
        let (narrowed, filter) = of(command, "pages > keeps a page (5 MB)");
        assert_eq!(
            narrowed,
            command.replacen("bun test ", "bun test -t \"$DEVFLOW_EXPLOIT_TEST\" ", 1)
        );
        assert_eq!(filter, "pages keeps a page \\(5 MB\\)$");
    }
}
