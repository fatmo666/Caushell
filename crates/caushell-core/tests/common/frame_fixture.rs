use std::collections::BTreeMap;

use caushell_core::ShellQueryCore;
use caushell_types::{
    CheckIntent, CheckRequest, CheckResponse, ExecutionFrameBinding, ExecutionFrameObservation,
};

pub fn with_native_observation(
    mut request: CheckRequest,
    native_variants: BTreeMap<String, String>,
) -> CheckRequest {
    if !native_variants.is_empty() {
        request.shell_state_before.execution_frame = Some(ExecutionFrameObservation {
            binding: ExecutionFrameBinding::for_request(&request, "native-fixture"),
            archive_defaults: Default::default(),
            native_variants,
            environment: Vec::new(),
            pathname: None,
            variables: Vec::new(),
            variable_values: Vec::new(),
            integer_variables: Default::default(),
        });
    }
    request
}

pub fn judge(
    core: &mut ShellQueryCore,
    request: CheckRequest,
    native_variants: BTreeMap<String, String>,
) -> CheckResponse {
    core.try_check_with_intent(
        with_native_observation(request, native_variants),
        CheckIntent::JudgeOnly,
    )
    .unwrap()
    .response
}
