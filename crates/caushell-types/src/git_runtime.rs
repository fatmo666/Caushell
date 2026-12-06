//! Immutable executor inventory; never inferred from guard-process state.
use serde::{Deserialize, Serialize};

use crate::FileContentIdentity;

/// Git resolved by the initial Bash, with its default system configuration path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitStartupObservation {
    pub executable: String,
    pub executable_identity: FileContentIdentity,
    pub path_environment: String,
    pub system_config: String,
}
