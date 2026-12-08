use serde::{Deserialize, Serialize};

use crate::ProvenanceEndpointUsage;

/// Selects declared endpoints on the same execution unit, not historical peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StateResourceSelector {
    Endpoint { usage: ProvenanceEndpointUsage },
    RequestEndpoints,
}

impl StateResourceSelector {
    pub fn includes(self, usage: ProvenanceEndpointUsage) -> bool {
        match self {
            Self::Endpoint { usage: selected } => usage == selected,
            Self::RequestEndpoints => matches!(
                usage,
                ProvenanceEndpointUsage::FetchSource | ProvenanceEndpointUsage::UploadTarget
            ),
        }
    }
}
