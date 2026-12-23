//! QEMU system device operands, after Shell expansion and option binding.
use crate::{
    BoundInvocation, BoundParameter, BoundValue, ConfiguredScalar, Effect, EffectKind,
    EffectTarget, InteractiveEscapeSurface, NetworkListenerTarget, PathAccessKind, PathPurpose,
    PathRole, PathSemantic, ProjectedSemanticValue, Residual, ResidualKind, ResidualSurface,
    SemanticType, SemanticValueResolution, SlotName, ValueProjection, project_value,
};
use caushell_types::{
    InteractiveEscapeCapability, InteractiveEscapeSurfaceKind, StateOperation,
    StateOperationDomain, StateOperationKind,
};

pub(crate) fn project_devices(bound: &mut BoundInvocation) {
    let snapshot = bound
        .applied_modifiers
        .iter()
        .any(|m| m.as_str() == "snapshot");
    let mut fields = Vec::new();
    for param in &bound.bound_parameters {
        let key = param.name.as_str();
        if !matches!(
            key,
            "drive"
                | "images"
                | "disk"
                | "serial"
                | "vnc"
                | "monitor"
                | "display"
                | "network"
                | "device"
        ) {
            continue;
        }
        for raw in &param.values {
            let mut arg = Operand {
                source: &param.name,
                raw,
                fields: &mut fields,
                effects: &mut bound.effects,
            };
            let parsed = match project_value(&ValueProjection::Identity, raw) {
                Some(SemanticValueResolution::Known(text)) => arg.decode(key, &text, snapshot),
                _ => None,
            };
            if parsed.is_none() {
                bound.operation_semantics_unresolved = true;
                bound.residuals.push(Residual::new(
                    ResidualKind::UnboundControlSurface,
                    ResidualSurface::Control,
                    format!("unresolved QEMU {key} operand"),
                ));
            }
        }
    }
    bound.bound_parameters.extend(fields);
}

struct Operand<'a> {
    source: &'a SlotName,
    raw: &'a BoundValue,
    fields: &'a mut Vec<BoundParameter>,
    effects: &'a mut Vec<Effect>,
}

impl Operand<'_> {
    fn field(&mut self, kind: &str, value: &str, semantic: SemanticType) -> SlotName {
        let name = SlotName::new(format!(
            "{}_{}_{}",
            self.source.as_str(),
            kind,
            self.fields.len()
        ));
        let mut field = BoundParameter::new(name.clone(), semantic).with_value(self.raw.clone());
        field.structured_source = Some(self.source.clone());
        field.projected_values = Some(vec![ProjectedSemanticValue {
            path_domain: None,
            source_index: 0,
            preserves_source: false,
            resolution: SemanticValueResolution::Known(value.to_owned()),
        }]);
        self.fields.push(field);
        name
    }

    fn path(&mut self, path: &str, write: bool) {
        let role = if write {
            PathRole::Write
        } else {
            PathRole::Read
        };
        let slot = self.field(
            "file",
            path,
            SemanticType::Path(PathSemantic {
                role,
                purpose: Some(PathPurpose::GenericOperand),
            }),
        );
        let kind = if write {
            EffectKind::WritePath
        } else {
            EffectKind::ReadPath
        };
        let mut effect = Effect::new(kind).for_slot(slot.as_str());
        effect.path_access = Some(PathAccessKind::ContentOpen);
        self.effects.push(effect);
    }

    fn listen(&mut self, address: &str, base: u16) -> Option<()> {
        let (host, number) = address.rsplit_once(':')?;
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let port = number.parse::<u16>().ok()?.checked_add(base)?;
        let mut scalar = |name, text: &str| ConfiguredScalar {
            slot: self.field(name, text, SemanticType::PlainValue),
            environment: None,
            default_value: None,
        };
        let mut effect = Effect::new(EffectKind::ListenNetwork);
        effect.target = EffectTarget::NetworkListener(NetworkListenerTarget {
            host: scalar("host", if host.is_empty() { "0.0.0.0" } else { host }),
            port: Some(scalar("port", &port.to_string())),
            unix_socket: None,
            inherited_fd: None,
        });
        self.effects.push(effect);
        Some(())
    }

    fn disk(&mut self, file: &str, writable: bool) -> Option<()> {
        if file.is_empty() {
            return Some(());
        }
        let file = file.strip_prefix("file:").unwrap_or(file);
        if file.split('/').next()?.contains(':') {
            return None;
        }
        self.path(file, false);
        if writable {
            self.path(file, true);
        }
        Some(())
    }

    fn decode(&mut self, key: &str, value: &str, snapshot: bool) -> Option<()> {
        if matches!(key, "disk" | "images") {
            return self.disk(value, !snapshot);
        }
        // QEMU option strings escape a literal comma by doubling it.
        let mut fields = Vec::<String>::new();
        let mut parts = value.split(',').peekable();
        while let Some(part) = parts.next() {
            let mut field = part.to_owned();
            while parts.peek() == Some(&"") {
                parts.next();
                field.push(',');
                field.push_str(parts.next().unwrap_or(""));
            }
            fields.push(field);
        }
        let head = fields.first()?.as_str();
        let options = if key == "drive" && head.contains('=') {
            &fields[..]
        } else {
            &fields[1..]
        };
        let option = |name: &str| {
            options.iter().rev().find_map(|s| {
                let (k, v) = s.split_once('=').unwrap_or((s.as_str(), "on"));
                (k == name).then_some(v)
            })
        };
        let enabled = |name| matches!(option(name), Some("on" | "yes" | "true" | "1"));
        match key {
            "drive" => {
                let Some(file) = option("file")
                    .or_else(|| option("file.filename"))
                    .or_else(|| (!head.contains('=')).then_some(head))
                else {
                    return Some(());
                };
                let temporary = option("snapshot").map_or(snapshot, |_| enabled("snapshot"));
                self.disk(
                    file,
                    !temporary && !enabled("readonly") && option("media") != Some("cdrom"),
                )?;
            }
            "network" => {
                if option("hostfwd").is_some() || option("guestfwd").is_some() {
                    let mut effect = Effect::new(EffectKind::StateOperation);
                    effect.state_operation = Some(StateOperation {
                        domain: StateOperationDomain::RemoteAccess,
                        operation: StateOperationKind::Control,
                        resource: None,
                    });
                    self.effects.push(effect);
                }
                if !matches!(head, "user" | "none" | "nic") {
                    return None;
                }
            }
            "device" => {
                if let Some(file) = option("file") {
                    if head != "loader" {
                        return None;
                    }
                    self.path(file, false);
                }
            }
            "vnc" | "display" => {
                let addr = if key == "display" {
                    match head.strip_prefix("vnc=") {
                        Some(addr) => addr,
                        None => return Some(()),
                    }
                } else {
                    head
                };
                if addr == "none" {
                    return Some(());
                }
                if let Some(path) = addr.strip_prefix("unix:") {
                    self.path(path, true);
                } else if !enabled("reverse") {
                    self.listen(addr, 5900)?;
                }
                if let Some(web) = option("websocket") {
                    if let Some(path) = web.strip_prefix("unix:") {
                        self.path(path, true);
                    } else if web == "on" {
                        self.listen(addr, 5700)?;
                    } else if web.contains(':') {
                        self.listen(web, 0)?;
                    } else if web != "off" {
                        let (host, _) = addr.rsplit_once(':')?;
                        self.listen(&format!("{host}:{web}"), 0)?;
                    }
                }
            }
            "serial" | "monitor" => {
                let multiplexed = head.strip_prefix("mon:");
                let addr = multiplexed.unwrap_or(head);
                let output_file = addr.strip_prefix("file:");
                let accepts_input = output_file.is_none() && !matches!(addr, "none" | "null");
                if accepts_input && (key == "monitor" || multiplexed.is_some()) {
                    self.effects.push(
                        Effect::new(EffectKind::OpenInteractiveEscapeSurface)
                            .with_interactive_escape_surface(InteractiveEscapeSurface {
                                kind: InteractiveEscapeSurfaceKind::Generic,
                                requires_tty: false,
                                requires_stdout_tty: false,
                                capabilities: vec![InteractiveEscapeCapability::WriteBufferToPath],
                            }),
                    );
                }
                if let Some(addr) = addr
                    .strip_prefix("tcp:")
                    .or_else(|| addr.strip_prefix("telnet:"))
                {
                    if enabled("server") {
                        self.listen(addr, 0)?;
                    }
                } else if let Some(path) = output_file {
                    self.path(path, true);
                } else if let Some(path) = addr.strip_prefix("unix:") {
                    if enabled("server") {
                        self.path(path, true);
                    }
                } else if !matches!(addr, "stdio" | "null" | "pty" | "vc" | "none" | "chardev") {
                    return None;
                }
                if let Some(log) = option("logfile") {
                    self.path(log, true);
                }
            }
            _ => unreachable!(),
        }
        Some(())
    }
}
