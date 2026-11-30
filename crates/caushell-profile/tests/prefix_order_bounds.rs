use caushell_profile::*;
use caushell_types::ShellKind;

fn values(source: &str, bindings: &SessionBindings) -> Vec<(String, SessionValue)> {
    let parsed = caushell_parse::parse_command(source, ShellKind::Bash).unwrap();
    materialize_prefix_environment(&parsed.commands[0], bindings)
}

#[test]
fn only_order_independent_prefix_values_are_concrete() {
    let base = SessionBindings::new().with_exact_scalar("value", "old");
    let result = values("value=new NEXT=$value value=last command", &base);
    assert_eq!(result[0].1, SessionValue::exact_scalar("new"));
    assert!(matches!(result[1].1, SessionValue::OpaqueDynamic { .. }));
    assert_eq!(result[2].1, SessionValue::exact_scalar("last"));
    assert_eq!(
        base.get("value").unwrap().value,
        &SessionValue::exact_scalar("old")
    );
    let same = values("value=old NEXT=$value command", &base);
    assert_eq!(same[1].1, SessionValue::exact_scalar("old"));
    let literal = values("A=left B=right command", &base);
    assert_eq!(literal[1].1, SessionValue::exact_scalar("right"));
}

#[test]
fn unknowns_and_source_order_are_not_guessed_from_variable_names() {
    let base = SessionBindings::new().with_exact_scalar("destination", "/outside");
    for source in [
        "destination=/workspace OUT=$destination command",
        "destination=/workspace OUT=${destination}/data command",
        "destination=$unknown OUT=$destination command",
    ] {
        assert!(
            matches!(
                values(source, &base)[1].1,
                SessionValue::OpaqueDynamic { .. }
            ),
            "{source}"
        );
    }
    assert!(
        matches!(values("OUT=$destination destination=/workspace command", &base)[0].1,
        SessionValue::ExactScalar(ref s) if s == "/outside")
    );
}

#[test]
fn execution_environment_keeps_caller_and_invocation_scopes_distinct() {
    let mut base = SessionBindings::new();
    base.set_environment_value("MODE", SessionValue::exact_scalar("inherited"));
    base.unexport("UNSET");
    let parsed = caushell_parse::parse_command(
        "MODE=local MODE='' VALUE=$UNKNOWN fixture",
        ShellKind::Bash,
    )
    .unwrap();
    let environment = ExecutionEnvironment::for_command(&base, &parsed.commands[0]);
    assert_eq!(environment.scalar("MODE"), Ok(Some("")));
    assert_eq!(environment.scalar("UNSET"), Ok(None));
    assert_eq!(environment.value("UNOBSERVED"), EnvironmentValueRef::Unknown);
    assert!(matches!(
        environment.value("VALUE"),
        EnvironmentValueRef::Present(SessionValue::OpaqueDynamic { .. })
    ));
    let child = environment.projected_bindings();
    for name in ["MODE", "UNSET", "UNOBSERVED", "VALUE"] {
        assert_eq!(environment.value(name), child.environment_value(name));
    }
    assert_eq!(
        ExecutionEnvironment::inherited(&base).scalar("MODE"),
        Ok(Some("inherited"))
    );
    assert_eq!(
        ExecutionEnvironment::unresolved(&base).value("MODE"),
        EnvironmentValueRef::Unknown
    );
}
