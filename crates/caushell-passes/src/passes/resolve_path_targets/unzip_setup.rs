use std::collections::BTreeMap;

use caushell_parse::ParsedCommandArtifact;
use caushell_runner::{ExecutionUnitOriginKind, ExecutionUnitResolveRecord};
use caushell_types::PathNamespaceEffect;

use super::{
    Input,
    directory_setup::{guarded_by_success, guarded_in_same_iteration},
};
use crate::support::unzip;

pub(super) fn completes_before_extraction(
    target: &Input,
    writer: &Input,
    records: &BTreeMap<&str, &ExecutionUnitResolveRecord>,
    parsed: Option<&ParsedCommandArtifact>,
) -> bool {
    let destination = unzip::destination(&writer.fact);
    let directory = unzip::directory_write(&writer.fact);
    if !destination && !directory && !unzip::unknown_member_write(&writer.fact) {
        return false;
    }
    let same = target.fact.source_node_id == writer.fact.source_node_id;
    // The invocation selects its output directory before writing members.
    if same && unzip::destination(&target.fact) {
        return true;
    }
    let Some(extraction) = records.get(writer.fact.source_node_id.as_str()) else {
        return false;
    };
    if extraction.origin_kind != ExecutionUnitOriginKind::TopLevel
        || (!destination
            && !unzip::ordinary_extraction(&extraction.result)
                .is_some_and(unzip::has_explicit_directory))
    {
        return false;
    }
    if same {
        return unzip::directory_write(&target.fact);
    }
    if target.namespace_effect != Some(PathNamespaceEffect::DirectoryCreate) {
        return false;
    }
    let Some(setup) = records.get(target.fact.source_node_id.as_str()) else {
        return false;
    };
    guarded_by_success(parsed, setup, extraction)
        || (destination
            && target.fact.lexical.concrete_path().is_some()
            && target.fact.lexical == writer.fact.lexical
            && guarded_in_same_iteration(setup, extraction))
}
