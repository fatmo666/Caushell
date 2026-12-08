//! Environment passed to an invocation. Shell-word expansion still uses the
//! pre-command bindings. The view applies prefix assignments only to lookups
//! for this invocation and to bindings projected for its children.
use std::cell::OnceCell;

use caushell_parse::{CommandFact, VariableAssignmentFact};
use caushell_types::{ShellEnvironmentSnapshot, ShellEnvironmentValue};

use crate::{EnvironmentValueRef, SessionBindings, SessionValue, materialize_prefix_environment};

pub fn non_path_prefix_assignments(
    command: &CommandFact,
) -> impl Iterator<Item = &VariableAssignmentFact> {
    command.prefix_assignments.iter().filter(|assignment| assignment.name != "PATH")
}

pub(crate) fn is_locale_setting(name: &str) -> bool {
    matches!(
        name,
        "LANG" | "LC_ALL" | "LC_COLLATE" | "LC_CTYPE" | "LC_MESSAGES" | "LC_MONETARY"
            | "LC_NUMERIC" | "LC_TIME"
    )
}

#[derive(Clone, Copy)]
enum Scope<'a> {
    Command(&'a CommandFact),
    Inherited,
    Unresolved,
}

pub struct ExecutionEnvironment<'a> {
    bindings: &'a SessionBindings,
    scope: Scope<'a>,
    prefix: OnceCell<Vec<(String, SessionValue)>>,
}

impl<'a> ExecutionEnvironment<'a> {
    pub fn for_command(bindings: &'a SessionBindings, command: &'a CommandFact) -> Self {
        Self::new(bindings, Scope::Command(command))
    }

    pub fn inherited(bindings: &'a SessionBindings) -> Self {
        Self::new(bindings, Scope::Inherited)
    }

    pub fn unresolved(bindings: &'a SessionBindings) -> Self {
        Self::new(bindings, Scope::Unresolved)
    }

    fn new(bindings: &'a SessionBindings, scope: Scope<'a>) -> Self {
        Self { bindings, scope, prefix: OnceCell::new() }
    }

    pub fn prefix_values(&self) -> &[(String, SessionValue)] {
        match self.scope {
            Scope::Command(command) => self
                .prefix
                .get_or_init(|| materialize_prefix_environment(command, self.bindings)),
            _ => &[],
        }
    }

    pub fn prefix_value(&self, name: &str) -> Option<&SessionValue> {
        self.prefix_values()
            .iter()
            .rev()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }

    pub fn value(&self, name: &str) -> EnvironmentValueRef<'_> {
        if matches!(self.scope, Scope::Unresolved) {
            return EnvironmentValueRef::Unknown;
        }
        self.prefix_value(name)
            .map_or_else(|| self.bindings.environment_value(name), EnvironmentValueRef::Present)
    }

    pub(crate) fn native_variant(&self, name: &str) -> Option<&str> {
        match self.scope {
            Scope::Inherited => self.bindings.native_variant(name),
            Scope::Command(command) if command.prefix_assignments.is_empty() => {
                self.bindings.native_variant(name)
            }
            _ => None,
        }
    }

    pub fn scalar(&self, name: &str) -> Result<Option<&str>, String> {
        match self.value(name) {
            EnvironmentValueRef::Absent => Ok(None),
            EnvironmentValueRef::Present(
                SessionValue::ExactScalar(value) | SessionValue::RuntimeProduced { value, .. },
            ) => Ok(Some(value)),
            _ => Err(format!("execution environment {name} is unresolved")),
        }
    }

    pub fn observation(&self, name: &str) -> ShellEnvironmentSnapshot {
        let value = match self.value(name) {
            EnvironmentValueRef::Absent => ShellEnvironmentValue::Absent,
            EnvironmentValueRef::Present(
                SessionValue::ExactScalar(value) | SessionValue::RuntimeProduced { value, .. },
            ) => ShellEnvironmentValue::Present { value: value.clone() },
            _ => ShellEnvironmentValue::Unknown,
        };
        ShellEnvironmentSnapshot { name: name.into(), value }
    }

    pub fn is_complete(&self) -> bool {
        !matches!(self.scope, Scope::Unresolved) && self.bindings.environment_is_complete()
    }

    pub fn names(&self) -> impl Iterator<Item = String> + '_ {
        let names = match self.scope {
            Scope::Unresolved => Default::default(),
            _ => self.bindings.environment_names(),
        };
        names.into_iter().chain(self.prefix_values().iter().map(|(name, _)| name.clone()))
    }

    pub fn projected_bindings(&self) -> SessionBindings {
        let mut projected = self.bindings.clone();
        if matches!(self.scope, Scope::Unresolved) {
            projected.forget_environment();
        }
        for (name, value) in self.prefix_values() {
            projected.set_child_environment_value(name, value.clone());
        }
        projected
    }
}
