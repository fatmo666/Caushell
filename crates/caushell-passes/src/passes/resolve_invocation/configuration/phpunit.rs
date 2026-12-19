use std::path::Path;

use caushell_profile::{
    BoundInvocation, CommandProfile, Effect, EffectKind, EffectTarget, PathPurpose,
    ResolvedInvocationArtifact, ScopedOptions, SemanticValueResolution, ValueProjection,
    project_value, root_option_ownership,
};
use caushell_types::PathNamespaceEffect;
use roxmltree::{Document, Node};

use super::{ConfigurationFiles, append_write_path};

pub(super) fn resolve(
    profile: &CommandProfile,
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    resolved: &mut ResolvedInvocationArtifact,
) {
    let Some(options) =
        root_option_ownership(profile, &resolved.materialized_projection.invocation)
    else {
        return;
    };
    let bound = &mut resolved.bound;
    let configured = bound
        .bound_parameters
        .iter()
        .filter(|parameter| parameter.name.as_str() == "configuration")
        .flat_map(|parameter| &parameter.values)
        .last()
        .map(|value| project_value(&ValueProjection::Identity, value));
    let explicit;
    let candidates: &[&str] = match &configured {
        Some(Some(SemanticValueResolution::Known(text))) => {
            explicit = [text.as_str()];
            &explicit
        }
        Some(_) => return,
        None if has_option(&options, "--no-configuration") => return,
        None => &["phpunit.xml", "phpunit.xml.dist", "phpunit.dist.xml"],
    };
    for candidate in candidates {
        let Some(path) = relative_to(cwd, candidate) else {
            return;
        };
        let file = match files.find(&path) {
            Ok(Some(file)) => file,
            Ok(None) => continue,
            Err(()) => return,
        };
        if file.is_regular(files.view) {
            if configured.is_none() {
                add_path(
                    bound,
                    EffectKind::LoadConfig,
                    &path,
                    PathPurpose::ToolConfig,
                );
            }
            let base = Path::new(&path).parent().and_then(Path::to_str);
            file.with_text(files.view, |text| {
                if let Ok(document) = Document::parse(text) {
                    apply_xml(bound, &options, base, document.root_element());
                }
            });
        }
        break;
    }
}

fn apply_xml(
    bound: &mut BoundInvocation,
    options: &ScopedOptions,
    base: Option<&str>,
    root: Node<'_, '_>,
) {
    if !root.has_tag_name("phpunit") {
        return;
    }
    if !has_option(options, "--bootstrap")
        && let Some(path) = root
            .attribute("bootstrap")
            .and_then(|path| relative_to(base, path))
    {
        add_path(
            bound,
            EffectKind::LoadInProcessCode,
            &path,
            PathPurpose::InProcessCode,
        );
    }
    let cli_cache = has_option(options, "--cache-directory");
    let result_cache = options
        .flags
        .iter()
        .rev()
        .find_map(|(_, flag)| match flag.as_str() {
            "--cache-result" => Some(true),
            "--do-not-cache-result" => Some(false),
            _ => None,
        })
        .unwrap_or_else(|| !matches!(root.attribute("cacheResult"), Some("false" | "0")));
    if !cli_cache {
        let (cache, effect) = match root.attribute("cacheDirectory") {
            Some(dir) => (Some(dir), None),
            None if result_cache => (
                root.attribute("cacheResultFile"),
                Some(PathNamespaceEffect::RegularFileWrite),
            ),
            None => (None, None),
        };
        if let Some(path) = cache.and_then(|path| relative_to(base, path)) {
            append_write_path(bound, Some(path), effect);
        }
    }
    if !has_option(options, "--coverage-cache")
        && !has_option(options, "--no-coverage")
        && let Some(path) = root
            .children()
            .find(|node| node.has_tag_name("coverage"))
            .and_then(|node| node.attribute("cacheDirectory"))
            .and_then(|path| relative_to(base, path))
    {
        append_write_path(bound, Some(path), None);
    }

    let cli_tests = bound
        .bound_parameters
        .iter()
        .any(|parameter| parameter.name.as_str() == "tests" && !parameter.values.is_empty());
    for node in root.descendants().filter(Node::is_element) {
        match node.parent_element() {
            Some(parent)
                if !cli_tests
                    && parent.has_tag_name("testsuite")
                    && parent.parent_element().is_some_and(|section| {
                        section.has_tag_name("testsuites") && section.parent_element() == Some(root)
                    })
                    && (node.has_tag_name("directory") || node.has_tag_name("file")) =>
            {
                if let Some(path) = node.text().and_then(|text| relative_to(base, text.trim())) {
                    add_path(
                        bound,
                        EffectKind::LoadInProcessCode,
                        &path,
                        PathPurpose::InProcessCode,
                    );
                }
            }
            Some(parent)
                if (parent.has_tag_name("logging") && parent.parent_element() == Some(root))
                    || (parent.has_tag_name("report")
                        && parent.parent_element().is_some_and(|section| {
                            section.has_tag_name("coverage")
                                && section.parent_element() == Some(root)
                        })) =>
            {
                if let Some(path) =
                    report_path(node, parent, options).and_then(|target| relative_to(base, target))
                {
                    append_write_path(bound, Some(path), None);
                }
            }
            _ => {}
        }
    }
}

fn report_path<'a>(
    node: Node<'a, '_>,
    parent: Node<'_, '_>,
    options: &ScopedOptions,
) -> Option<&'a str> {
    let name = node.tag_name().name();
    let (flag, attribute, coverage) = if parent.has_tag_name("logging") {
        match name {
            "junit" => ("log-junit", "outputFile", false),
            "teamcity" => ("log-teamcity", "outputFile", false),
            "testdoxHtml" => ("testdox-html", "outputFile", false),
            "testdoxText" => ("testdox-text", "outputFile", false),
            "testdoxXml" => ("testdox-xml", "outputFile", false),
            "log" => {
                let kind = node.attribute("type")?;
                let flag = match kind {
                    "junit" => "log-junit",
                    "teamcity" => "log-teamcity",
                    "testdox-html" | "testdox-text" | "testdox-xml" | "coverage-clover"
                    | "coverage-crap4j" | "coverage-html" | "coverage-php" | "coverage-text"
                    | "coverage-xml" => kind,
                    _ => return None,
                };
                (flag, "target", kind.starts_with("coverage-"))
            }
            _ => return None,
        }
    } else {
        match name {
            "clover" => ("coverage-clover", "outputFile", true),
            "cobertura" => ("coverage-cobertura", "outputFile", true),
            "crap4j" => ("coverage-crap4j", "outputFile", true),
            "html" => ("coverage-html", "outputDirectory", true),
            "php" => ("coverage-php", "outputFile", true),
            "text" => ("coverage-text", "outputFile", true),
            "xml" => ("coverage-xml", "outputDirectory", true),
            _ => return None,
        }
    };
    let disabled = if coverage {
        "--no-coverage"
    } else {
        "--no-logging"
    };
    (!has_option(options, disabled)
        && !options
            .flags
            .iter()
            .any(|(_, option)| option.as_str().strip_prefix("--") == Some(flag)))
    .then(|| node.attribute(attribute))
    .flatten()
    .filter(|target| *target != "php://stdout" && *target != "php://stderr")
}

fn has_option(options: &ScopedOptions, name: &str) -> bool {
    options.flags.iter().any(|(_, flag)| flag.as_str() == name)
}

fn relative_to(base: Option<&str>, path: &str) -> Option<String> {
    if path.is_empty() {
        None
    } else if Path::new(path).is_absolute() {
        Some(path.to_owned())
    } else {
        Some(Path::new(base?).join(path).to_str()?.to_owned())
    }
}

fn add_path(bound: &mut BoundInvocation, kind: EffectKind, path: &str, purpose: PathPurpose) {
    let mut effect = Effect::new(kind);
    effect.target = EffectTarget::ToolConventionPath(caushell_profile::ToolConventionPathTarget {
        path: path.to_owned(),
        convention: "phpunit_configuration".into(),
        purpose: Some(purpose),
    });
    bound.effects.push(effect);
}
