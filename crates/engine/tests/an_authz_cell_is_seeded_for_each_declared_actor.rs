//! What only some may do is asked of each of the project's roles: a cell
//! per role on an item's boundary and on a file the threat model names.

use devflow_engine::config::Severity;
use devflow_engine::coverage::{seeded, Seeds, Source};

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];

#[test]
fn an_authz_cell_is_seeded_for_each_declared_actor() {
    let files = ["src/api/orders.ts".to_owned()];
    let actors = ["anon", "member", "admin"].map(str::to_owned);
    let model = "# Threat model\n\n## Surfaces\n\n- orders, paths: [src/api/**]\n";
    let cells = seeded(&Seeds {
        diff: "",
        files: &files,
        boundary: true,
        threat_model: Some(model),
        actors: &actors,
        block_on: &BLOCK_ON,
    })
    .cells;
    for (source, surface) in [
        (Source::Abuse, "item"),
        (Source::ThreatModel, "src/api/orders.ts"),
    ] {
        let roles: Vec<&str> = cells
            .iter()
            .filter(|cell| {
                cell.source == source && cell.class == "authz" && cell.surface == surface
            })
            .filter_map(|cell| cell.actor.as_deref())
            .collect();
        assert_eq!(roles, ["anon", "member", "admin"]);
    }
    let mut ids: Vec<&str> = cells.iter().map(|cell| cell.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), cells.len());
}
