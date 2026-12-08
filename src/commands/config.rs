use std::fs;
use std::path::Path;

use dialoguer::{Input, Select};
use serde_json::Value;

use crate::cli::ConfigAction;
use crate::collection::{fetch_all_features, fetch_collection_index};
use crate::devcontainer::compose::compose_recipe_config;
use crate::devcontainer::recipe::Recipe;
use crate::devcontainer::secrets::settings::{parse_fallback, parse_op_timeout};
use crate::runtime::{
    ACCEPTED_RUNTIME_VALUES, ALLOW_RELAY_PROPERTY, DEFAULT_RUNTIME_PROPERTY,
    DOCKER_SOCKET_PROPERTY, OP_TIMEOUT_PROPERTY, RuntimeName, SECRETS_FALLBACK_PROPERTY,
    detect_runtime,
};
use crate::tui::prompts;
use crate::util::workspace::{ConfigSource, find_config_source};

/// Tracks where config changes should be written.
struct ConfigTarget<'a> {
    /// The concrete devcontainer.json for direct configs.
    config_path: Option<&'a Path>,
    /// The effective config value for recipe configs.
    config_value: Option<Value>,
    /// If present, persist changes to recipe.json customizations.
    recipe_path: Option<&'a Path>,
    kind: ConfigTargetKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfigTargetKind {
    Base,
    Devcontainer,
}

/// Entry point for `dev config` (workspace-scoped).
pub async fn run_workspace(
    workspace: &Path,
    runtime_override: Option<&str>,
    action: Option<ConfigAction>,
    verbose: u8,
) -> anyhow::Result<()> {
    if let Some(ConfigAction::Explain { json, no_base }) = action {
        return super::config_explain::run(workspace, runtime_override, json, no_base).await;
    }
    match find_config_source(workspace)? {
        ConfigSource::Direct(path) => run(&path, action, verbose).await,
        ConfigSource::Recipe(recipe_path) => {
            let recipe = Recipe::from_path(&recipe_path)?;
            let composed = compose_recipe_config(
                &recipe_path,
                &recipe,
                &detected_runtime_name(runtime_override).await,
                true,
            )?;
            let target = ConfigTarget {
                config_path: None,
                config_value: Some(composed.value),
                recipe_path: Some(&recipe_path),
                kind: ConfigTargetKind::Devcontainer,
            };
            run_with_target(&target, action, verbose).await
        }
    }
}

/// The runtime whose `~/.dev/<runtime>/devcontainer.json` layer `dev up` would apply.
///
/// `dev config` only reads, so a machine with no reachable runtime should still be
/// able to inspect its config; falling back to `docker` keeps that working and
/// matches the layer `dev up` picks by default.
pub(crate) async fn detected_runtime_name(runtime_override: Option<&str>) -> String {
    match detect_runtime(runtime_override).await {
        Ok(runtime) => runtime.runtime_name().to_string(),
        Err(_) => "docker".to_string(),
    }
}

/// Core config logic, operating on a given config path (no recipe persistence).
/// Used by global config commands.
pub async fn run(
    config_path: &Path,
    action: Option<ConfigAction>,
    verbose: u8,
) -> anyhow::Result<()> {
    run_with_kind(config_path, action, verbose, ConfigTargetKind::Devcontainer).await
}

/// Core config logic for the base dev configuration.
pub async fn run_base(
    config_path: &Path,
    action: Option<ConfigAction>,
    verbose: u8,
) -> anyhow::Result<()> {
    run_with_kind(config_path, action, verbose, ConfigTargetKind::Base).await
}

async fn run_with_kind(
    config_path: &Path,
    action: Option<ConfigAction>,
    verbose: u8,
    kind: ConfigTargetKind,
) -> anyhow::Result<()> {
    if matches!(action, Some(ConfigAction::Explain { .. })) {
        anyhow::bail!(
            "`explain` shows which configuration layer each value came from, so it is \
             workspace-scoped; run `dev config explain` inside a project"
        );
    }
    let target = ConfigTarget {
        config_path: Some(config_path),
        config_value: None,
        recipe_path: None,
        kind,
    };
    run_with_target(&target, action, verbose).await
}

/// Core config logic with optional recipe dual-write.
async fn run_with_target(
    target: &ConfigTarget<'_>,
    action: Option<ConfigAction>,
    verbose: u8,
) -> anyhow::Result<()> {
    match action {
        Some(ConfigAction::Set { property, value }) => config_set(target, &property, &value),
        Some(ConfigAction::Unset { property }) => config_unset(target, &property),
        Some(ConfigAction::Add { property, value }) => config_add(target, &property, &value),
        Some(ConfigAction::Remove { property, value }) => config_remove(target, &property, &value),
        Some(ConfigAction::List) => config_list(target),
        // Intercepted by `run_workspace` / rejected by `run_with_kind` before
        // a target is built; reaching here is a wiring bug.
        Some(ConfigAction::Explain { .. }) => {
            unreachable!("explain handled before target dispatch")
        }
        None => interactive(target, verbose).await,
    }
}

// --- Property type classification ---

enum PropertyType {
    Scalar,
    Array,
    KeyValueMap,
    FeatureMap,
    Lifecycle,
}

const LIFECYCLE_COMMANDS: &[&str] = &[
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
];

fn property_type(name: &str) -> PropertyType {
    match name {
        "features" => PropertyType::FeatureMap,
        "forwardPorts" => PropertyType::Array,
        "mounts" | "volumes" => PropertyType::Array,
        "remoteEnv" | "containerEnv" => PropertyType::KeyValueMap,
        n if LIFECYCLE_COMMANDS.contains(&n) => PropertyType::Lifecycle,
        _ => PropertyType::Scalar,
    }
}

// --- JSON read/write helpers ---

fn read_config(path: &Path) -> anyhow::Result<Value> {
    let raw = fs::read_to_string(path)?;
    let json: Value = crate::devcontainer::jsonc::parse_jsonc(&raw)?;
    Ok(json)
}

fn write_config(path: &Path, json: &Value) -> anyhow::Result<()> {
    let formatted = serde_json::to_string_pretty(json)?;
    fs::write(path, formatted)?;
    Ok(())
}

fn read_target_config(target: &ConfigTarget<'_>) -> anyhow::Result<Value> {
    if let Some(value) = &target.config_value {
        return Ok(value.clone());
    }
    let path = target
        .config_path
        .ok_or_else(|| anyhow::anyhow!("No devcontainer.json path for config target"))?;
    read_config(path)
}

fn write_target_config(target: &ConfigTarget<'_>, json: &Value) -> anyhow::Result<()> {
    if target.recipe_path.is_some() {
        return Ok(());
    }
    let path = target
        .config_path
        .ok_or_else(|| anyhow::anyhow!("No devcontainer.json path for config target"))?;
    write_config(path, json)
}

// --- Pure mutation functions (operate on a JSON object in memory) ---

/// The map a dotted property's last segment lives in, and that segment.
///
/// `sshAgent.allowRelay` is a sub-key of an object, so a flat insert would
/// write a top-level key with a dot in its name that nothing ever reads.
/// Properties without a dot take the same path and land where they always
/// did. `create` says whether a missing intermediate object is made on the
/// way: a write makes it, a read or a removal does not.
fn nested_entry<'a>(
    obj: &'a mut serde_json::Map<String, Value>,
    property: &'a str,
    create: bool,
) -> Option<(&'a mut serde_json::Map<String, Value>, &'a str)> {
    let mut current = obj;
    let mut segments = property.split('.').peekable();
    while let Some(segment) = segments.next() {
        if segments.peek().is_none() {
            return Some((current, segment));
        }
        if create {
            current
                .entry(segment)
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
        }
        current = current.get_mut(segment)?.as_object_mut()?;
    }
    None
}

/// The value at a dotted property, for the readers that only look.
fn nested_value<'a>(json: &'a Value, property: &str) -> Option<&'a Value> {
    let mut current = json;
    for segment in property.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

/// The JSON `config set` writes for a command-line value.
fn scalar_value(value: &str) -> Value {
    if let Ok(n) = value.parse::<u64>() {
        Value::Number(n.into())
    } else if let Ok(b) = value.parse::<bool>() {
        Value::Bool(b)
    } else {
        Value::String(value.to_string())
    }
}

fn apply_set(obj: &mut serde_json::Map<String, Value>, property: &str, value: &str) -> String {
    let json_value = scalar_value(value);
    match nested_entry(obj, property, /* create */ true) {
        Some((map, key)) => {
            map.insert(key.to_string(), json_value);
            format!("Set {property} = {value}")
        }
        None => format!("{property} is not an object in this file, so it was left alone"),
    }
}

fn apply_unset(obj: &mut serde_json::Map<String, Value>, property: &str) -> String {
    let removed = match nested_entry(obj, property, /* create */ false) {
        Some((map, key)) => map.remove(key).is_some(),
        None => false,
    };
    if removed {
        format!("Removed {property}")
    } else {
        format!("Property {property} not found")
    }
}

fn apply_add(
    obj: &mut serde_json::Map<String, Value>,
    property: &str,
    value: &str,
) -> anyhow::Result<String> {
    match property_type(property) {
        PropertyType::FeatureMap => {
            let features = obj
                .entry(property)
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(map) = features.as_object_mut() {
                map.insert(value.to_string(), serde_json::json!({}));
            }
            Ok(format!("Added feature {value}"))
        }
        PropertyType::Array => {
            let arr = obj
                .entry(property)
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(vec) = arr.as_array_mut() {
                if property == "forwardPorts" {
                    let new_value = if let Some((host_str, container_str)) = value.split_once(':') {
                        let _host: u16 = host_str
                            .parse()
                            .map_err(|_| anyhow::anyhow!("Invalid host port in: {value}"))?;
                        let _container: u16 = container_str
                            .parse()
                            .map_err(|_| anyhow::anyhow!("Invalid container port in: {value}"))?;
                        Value::String(value.to_string())
                    } else {
                        let port: u16 = value
                            .parse()
                            .map_err(|_| anyhow::anyhow!("Invalid port number: {value}"))?;
                        Value::Number(port.into())
                    };
                    if vec.contains(&new_value) {
                        Ok(format!("Port {value} already forwarded"))
                    } else {
                        vec.push(new_value);
                        Ok(format!("Added port {value}"))
                    }
                } else {
                    vec.push(Value::String(value.to_string()));
                    Ok(format!("Added {value} to {property}"))
                }
            } else {
                Ok(String::new())
            }
        }
        PropertyType::KeyValueMap => {
            let (key, val) = value
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("Expected KEY=VALUE format, got: {value}"))?;
            let map = obj
                .entry(property)
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(m) = map.as_object_mut() {
                m.insert(key.to_string(), Value::String(val.to_string()));
            }
            Ok(format!("Set {property}.{key} = {val}"))
        }
        PropertyType::Lifecycle => {
            let (label, cmd) = value.split_once('=').ok_or_else(|| {
                anyhow::anyhow!(
                    "Expected LABEL=COMMAND format for lifecycle add, got: {value}\n\
                     Use 'set' for a simple string command, or 'add' with label=command for the object form"
                )
            })?;

            let entry = obj
                .entry(property)
                .or_insert_with(|| Value::Object(serde_json::Map::new()));

            match entry {
                Value::String(s) => {
                    let mut map = serde_json::Map::new();
                    map.insert("default".to_string(), Value::String(s.clone()));
                    map.insert(label.to_string(), Value::String(cmd.to_string()));
                    *entry = Value::Object(map);
                }
                Value::Array(a) => {
                    let mut map = serde_json::Map::new();
                    map.insert("default".to_string(), Value::Array(a.clone()));
                    map.insert(label.to_string(), Value::String(cmd.to_string()));
                    *entry = Value::Object(map);
                }
                Value::Object(map) => {
                    map.insert(label.to_string(), Value::String(cmd.to_string()));
                }
                _ => {
                    let mut map = serde_json::Map::new();
                    map.insert(label.to_string(), Value::String(cmd.to_string()));
                    *entry = Value::Object(map);
                }
            }
            Ok(format!("Added {property}[{label}] = {cmd}"))
        }
        PropertyType::Scalar => {
            anyhow::bail!("Property '{property}' is scalar — use 'set' instead of 'add'")
        }
    }
}

fn apply_remove(
    obj: &mut serde_json::Map<String, Value>,
    property: &str,
    value: &str,
) -> anyhow::Result<String> {
    match property_type(property) {
        PropertyType::FeatureMap => {
            if let Some(features) = obj.get_mut(property).and_then(|v| v.as_object_mut()) {
                if features.remove(value).is_some() {
                    Ok(format!("Removed feature {value}"))
                } else {
                    Ok(format!("Feature {value} not found"))
                }
            } else {
                Ok(format!("No {property} configured"))
            }
        }
        PropertyType::Array => {
            if let Some(arr) = obj.get_mut(property).and_then(|v| v.as_array_mut()) {
                let before = arr.len();
                if property == "forwardPorts" {
                    if value.contains(':') {
                        arr.retain(|v| v.as_str() != Some(value));
                    } else {
                        let port: u16 = value
                            .parse()
                            .map_err(|_| anyhow::anyhow!("Invalid port number: {value}"))?;
                        arr.retain(|v| v.as_u64() != Some(port as u64));
                    }
                } else {
                    arr.retain(|v| v.as_str() != Some(value));
                }
                if arr.len() < before {
                    Ok(format!("Removed {value} from {property}"))
                } else {
                    Ok(format!("{value} not found in {property}"))
                }
            } else {
                Ok(format!("No {property} configured"))
            }
        }
        PropertyType::KeyValueMap => {
            if let Some(map) = obj.get_mut(property).and_then(|v| v.as_object_mut()) {
                if map.remove(value).is_some() {
                    Ok(format!("Removed {value} from {property}"))
                } else {
                    Ok(format!("{value} not found in {property}"))
                }
            } else {
                Ok(format!("No {property} configured"))
            }
        }
        PropertyType::Lifecycle => {
            if let Some(map) = obj.get_mut(property).and_then(|v| v.as_object_mut()) {
                if map.remove(value).is_some() {
                    if map.len() == 1
                        && let Some((_, single_val)) = map.iter().next()
                    {
                        let simplified = single_val.clone();
                        obj.insert(property.to_string(), simplified);
                    }
                    Ok(format!("Removed {value} from {property}"))
                } else {
                    Ok(format!("Label '{value}' not found in {property}"))
                }
            } else {
                anyhow::bail!(
                    "{property} is not in object form — use 'unset' to remove it entirely"
                )
            }
        }
        PropertyType::Scalar => {
            anyhow::bail!("Property '{property}' is scalar — use 'unset' instead of 'remove'")
        }
    }
}

// --- Recipe persistence helper ---

/// Persist a mutation to the recipe's customizations field.
fn persist_to_recipe(
    recipe_path: &Path,
    mutate: impl FnOnce(&mut serde_json::Map<String, Value>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut recipe = Recipe::from_path(recipe_path)?;
    let obj = recipe
        .customizations
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("recipe customizations is not a JSON object"))?;
    mutate(obj)?;
    recipe.write_to(recipe_path)?;
    Ok(())
}

// --- Action handlers (read file, apply mutation, write file, optionally persist to recipe) ---

/// Base-scope-only scalar keys, shared by `config_list` and
/// `interactive_other` so the two lists can't drift apart the way
/// `defaultRuntime`-shaped keys otherwise tend to.
const BASE_ONLY_SCALAR_KEYS: [&str; 5] = [
    DEFAULT_RUNTIME_PROPERTY,
    DOCKER_SOCKET_PROPERTY,
    ALLOW_RELAY_PROPERTY,
    SECRETS_FALLBACK_PROPERTY,
    OP_TIMEOUT_PROPERTY,
];

/// Every base-only key refuses a project or global target the same way; only
/// the example it points the user at differs. Binding the key list by length
/// makes a new entry in `BASE_ONLY_SCALAR_KEYS` a compile error here rather
/// than a key handed `defaultRuntime`'s example.
fn base_only_scope_error(property: &str) -> anyhow::Error {
    let [
        default_runtime,
        docker_socket,
        allow_relay,
        secrets_fallback,
        op_timeout,
    ] = BASE_ONLY_SCALAR_KEYS;
    let example = if property == docker_socket {
        "<path>"
    } else if property == default_runtime {
        "<docker|podman|apple>"
    } else if property == allow_relay || property == secrets_fallback {
        "<true|false>"
    } else if property == op_timeout {
        "<seconds>"
    } else {
        "<value>"
    };
    anyhow::anyhow!(
        "{property} is a user-wide dev preference. Use `dev base config set {property} {example}`."
    )
}

/// Checks the value as `apply_set` will write it, with the rules the reader
/// applies, so a value `set` accepts never reads back as a warning.
fn check_secret_setting_value(property: &str, value: &str) -> anyhow::Result<()> {
    let written = scalar_value(value);
    if property == SECRETS_FALLBACK_PROPERTY && parse_fallback(&written).is_none() {
        anyhow::bail!("{SECRETS_FALLBACK_PROPERTY} must be true or false: '{value}'.");
    }
    if property == OP_TIMEOUT_PROPERTY && parse_op_timeout(&written).is_none() {
        anyhow::bail!(
            "{OP_TIMEOUT_PROPERTY} must be a whole number of seconds, at least 1: '{value}'."
        );
    }
    Ok(())
}

fn config_set(target: &ConfigTarget<'_>, property: &str, value: &str) -> anyhow::Result<()> {
    if BASE_ONLY_SCALAR_KEYS.contains(&property) && target.kind != ConfigTargetKind::Base {
        return Err(base_only_scope_error(property));
    }
    if property == DEFAULT_RUNTIME_PROPERTY && RuntimeName::parse(value).is_none() {
        anyhow::bail!(
            "Invalid {DEFAULT_RUNTIME_PROPERTY} value '{value}'. Accepted values: {ACCEPTED_RUNTIME_VALUES}."
        );
    }
    if property == DOCKER_SOCKET_PROPERTY && !value.starts_with('/') {
        anyhow::bail!("{DOCKER_SOCKET_PROPERTY} must be an absolute path: '{value}'.");
    }
    check_secret_setting_value(property, value)?;

    let mut json = read_target_config(target)?;
    let obj = json
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("devcontainer.json is not a JSON object"))?;
    let msg = apply_set(obj, property, value);
    write_target_config(target, &json)?;
    println!("{msg}");

    if let Some(recipe_path) = target.recipe_path {
        persist_to_recipe(recipe_path, |obj| {
            apply_set(obj, property, value);
            Ok(())
        })?;
    }
    Ok(())
}

fn config_unset(target: &ConfigTarget<'_>, property: &str) -> anyhow::Result<()> {
    let mut json = read_target_config(target)?;
    let obj = json
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("devcontainer.json is not a JSON object"))?;
    let msg = apply_unset(obj, property);
    write_target_config(target, &json)?;
    println!("{msg}");

    if let Some(recipe_path) = target.recipe_path {
        persist_to_recipe(recipe_path, |obj| {
            apply_unset(obj, property);
            Ok(())
        })?;
    }
    Ok(())
}

fn config_add(target: &ConfigTarget<'_>, property: &str, value: &str) -> anyhow::Result<()> {
    let mut json = read_target_config(target)?;
    let obj = json
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("devcontainer.json is not a JSON object"))?;
    let msg = apply_add(obj, property, value)?;
    write_target_config(target, &json)?;
    println!("{msg}");

    if let Some(recipe_path) = target.recipe_path {
        persist_to_recipe(recipe_path, |obj| {
            apply_add(obj, property, value)?;
            Ok(())
        })?;
    }
    Ok(())
}

fn config_remove(target: &ConfigTarget<'_>, property: &str, value: &str) -> anyhow::Result<()> {
    let mut json = read_target_config(target)?;
    let obj = json
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("devcontainer.json is not a JSON object"))?;
    let msg = apply_remove(obj, property, value)?;
    write_target_config(target, &json)?;
    println!("{msg}");

    if let Some(recipe_path) = target.recipe_path {
        persist_to_recipe(recipe_path, |obj| {
            apply_remove(obj, property, value)?;
            Ok(())
        })?;
    }
    Ok(())
}

fn config_list(target: &ConfigTarget<'_>) -> anyhow::Result<()> {
    let json = read_target_config(target)?;
    let obj = json
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("devcontainer.json is not a JSON object"))?;

    let scalar_keys: Vec<&str> = if target.kind == ConfigTargetKind::Base {
        ["name", "image", "remoteUser", "shutdownAction", "waitFor"]
            .into_iter()
            .chain(BASE_ONLY_SCALAR_KEYS)
            .collect()
    } else {
        vec!["name", "image", "remoteUser", "shutdownAction", "waitFor"]
    };
    // Scalars
    for key in &scalar_keys {
        if let Some(val) = nested_value(&json, key) {
            println!("{key}: {}", format_value(val));
        }
    }

    // Features
    if let Some(features) = obj.get("features").and_then(|v| v.as_object())
        && !features.is_empty()
    {
        println!("features:");
        for key in features.keys() {
            println!("  - {key}");
        }
    }

    // Forward ports
    if let Some(ports) = obj.get("forwardPorts").and_then(|v| v.as_array())
        && !ports.is_empty()
    {
        let ports_str: Vec<String> = ports.iter().map(format_value).collect();
        println!("forwardPorts: {}", ports_str.join(", "));
    }

    // Env maps
    for key in ["remoteEnv", "containerEnv"] {
        if let Some(env) = obj.get(key).and_then(|v| v.as_object())
            && !env.is_empty()
        {
            println!("{key}:");
            for (k, v) in env {
                println!("  {k}={}", format_value(v));
            }
        }
    }

    // Mounts
    if let Some(mounts) = obj.get("mounts").and_then(|v| v.as_array())
        && !mounts.is_empty()
    {
        println!("mounts:");
        for m in mounts {
            println!("  - {}", format_value(m));
        }
    }

    // Lifecycle commands
    for key in LIFECYCLE_COMMANDS {
        if let Some(val) = obj.get(*key) {
            match val {
                Value::String(s) => println!("{key}: {s}"),
                Value::Array(arr) => {
                    let cmds: Vec<String> = arr.iter().map(format_value).collect();
                    println!("{key}: [{}]", cmds.join(", "));
                }
                Value::Object(map) => {
                    println!("{key}:");
                    for (label, cmd) in map {
                        match cmd {
                            Value::String(s) => println!("  {label}: {s}"),
                            Value::Array(arr) => {
                                let cmds: Vec<String> = arr.iter().map(format_value).collect();
                                println!("  {label}: [{}]", cmds.join(", "));
                            }
                            other => println!("  {label}: {other}"),
                        }
                    }
                }
                other => println!("{key}: {}", format_value(other)),
            }
        }
    }

    Ok(())
}

fn format_value(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

// --- Interactive menu ---

async fn interactive(target: &ConfigTarget<'_>, verbose: u8) -> anyhow::Result<()> {
    let categories = [
        "Image & base setup",
        "Features",
        "Forwarded ports",
        "Environment variables",
        "Mounts",
        "Lifecycle commands",
        "Other settings",
        "Show current config",
    ];

    let selection = Select::new()
        .with_prompt("What would you like to configure?")
        .items(&categories)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    match selection {
        0 => interactive_image(target)?,
        1 => interactive_features(target, verbose).await?,
        2 => interactive_ports(target)?,
        3 => interactive_env(target)?,
        4 => interactive_mounts(target)?,
        5 => interactive_lifecycle(target)?,
        6 => interactive_other(target)?,
        7 => config_list(target)?,
        _ => unreachable!(),
    }

    Ok(())
}

fn interactive_image(target: &ConfigTarget<'_>) -> anyhow::Result<()> {
    let json = read_target_config(target)?;
    let current = json.get("image").and_then(|v| v.as_str()).unwrap_or("");

    let prompt = if current.is_empty() {
        "Container image".to_string()
    } else {
        format!("Container image (current: {current})")
    };

    let value: String = Input::new()
        .with_prompt(&prompt)
        .allow_empty(true)
        .interact_text()?;

    if value.is_empty() {
        if !current.is_empty() {
            config_unset(target, "image")?;
        }
    } else {
        config_set(target, "image", &value)?;
    }
    Ok(())
}

async fn interactive_features(target: &ConfigTarget<'_>, _verbose: u8) -> anyhow::Result<()> {
    let actions = ["Add features", "Remove features"];
    let selection = Select::new()
        .with_prompt("Action")
        .items(&actions)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    match selection {
        0 => {
            // Add features — reuse multi_select_features
            eprintln!("Fetching feature catalog...");
            let collections = fetch_collection_index(false).await?;
            let features = fetch_all_features(&collections, false).await;

            if features.is_empty() {
                println!("No features available.");
                return Ok(());
            }

            // Get currently selected features for pre-selection
            let json = read_target_config(target)?;
            let preselected: Vec<String> = json
                .get("features")
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();

            let selected = prompts::multi_select_features(&features, &preselected)?;

            // Add newly selected features via config_add for proper dual-write
            for feature_ref in &selected {
                config_add(target, "features", feature_ref)?;
            }
            println!("Features updated.");
        }
        1 => {
            // Remove features
            let json = read_target_config(target)?;
            let features: Vec<String> = json
                .get("features")
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();

            if features.is_empty() {
                println!("No features configured.");
                return Ok(());
            }

            let dims = crate::tui::term_dimensions();
            let display: Vec<String> = features
                .iter()
                .map(|f| crate::tui::truncate_to_width(f, dims.max_width))
                .collect();
            let selections = dialoguer::MultiSelect::new()
                .with_prompt("Select features to remove (space to toggle, enter to confirm)")
                .items(&display)
                .max_length(dims.max_length)
                .interact_opt()?
                .unwrap_or_default();

            for idx in selections {
                config_remove(target, "features", &features[idx])?;
            }
        }
        _ => unreachable!(),
    }

    Ok(())
}

fn interactive_ports(target: &ConfigTarget<'_>) -> anyhow::Result<()> {
    let actions = ["Add port", "Remove port"];
    let selection = Select::new()
        .with_prompt("Action")
        .items(&actions)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    match selection {
        0 => {
            let port: String = Input::new().with_prompt("Port number").interact_text()?;
            config_add(target, "forwardPorts", &port)?;
        }
        1 => {
            let json = read_target_config(target)?;
            let ports: Vec<String> = json
                .get("forwardPorts")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().map(format_value).collect())
                .unwrap_or_default();

            if ports.is_empty() {
                println!("No forwarded ports configured.");
                return Ok(());
            }

            let sel = Select::new()
                .with_prompt("Select port to remove")
                .items(&ports)
                .interact_opt()?
                .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

            config_remove(target, "forwardPorts", &ports[sel])?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn interactive_env(target: &ConfigTarget<'_>) -> anyhow::Result<()> {
    let env_types = ["remoteEnv", "containerEnv"];
    let env_sel = Select::new()
        .with_prompt("Which environment?")
        .items(&env_types)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    let env_key = env_types[env_sel];

    let actions = ["Add variable", "Remove variable"];
    let action_sel = Select::new()
        .with_prompt("Action")
        .items(&actions)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    match action_sel {
        0 => {
            let kv: String = Input::new().with_prompt("KEY=VALUE").interact_text()?;
            config_add(target, env_key, &kv)?;
        }
        1 => {
            let json = read_target_config(target)?;
            let keys: Vec<String> = json
                .get(env_key)
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();

            if keys.is_empty() {
                println!("No {env_key} variables configured.");
                return Ok(());
            }

            let sel = Select::new()
                .with_prompt("Select variable to remove")
                .items(&keys)
                .interact_opt()?
                .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

            config_remove(target, env_key, &keys[sel])?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn interactive_mounts(target: &ConfigTarget<'_>) -> anyhow::Result<()> {
    let actions = ["Add mount", "Remove mount"];
    let selection = Select::new()
        .with_prompt("Action")
        .items(&actions)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    match selection {
        0 => {
            let mount: String = Input::new()
                .with_prompt("Mount string (e.g. source=mydata,target=/data,type=volume)")
                .interact_text()?;
            config_add(target, "mounts", &mount)?;
        }
        1 => {
            let json = read_target_config(target)?;
            let mounts: Vec<String> = json
                .get("mounts")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().map(format_value).collect())
                .unwrap_or_default();

            if mounts.is_empty() {
                println!("No mounts configured.");
                return Ok(());
            }

            let sel = Select::new()
                .with_prompt("Select mount to remove")
                .items(&mounts)
                .interact_opt()?
                .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

            config_remove(target, "mounts", &mounts[sel])?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn interactive_lifecycle(target: &ConfigTarget<'_>) -> anyhow::Result<()> {
    let sel = Select::new()
        .with_prompt("Which lifecycle command?")
        .items(LIFECYCLE_COMMANDS)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    let key = LIFECYCLE_COMMANDS[sel];

    let json = read_target_config(target)?;
    let current = json.get(key);

    // Show current value
    let current_desc = match current {
        Some(Value::String(s)) => format!("string: {s}"),
        Some(Value::Array(a)) => {
            let cmds: Vec<String> = a.iter().map(format_value).collect();
            format!("array: [{}]", cmds.join(", "))
        }
        Some(Value::Object(map)) => {
            let labels: Vec<&String> = map.keys().collect();
            format!(
                "object with labels: {}",
                labels
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        _ => "not set".to_string(),
    };

    println!("Current {key}: {current_desc}");

    let actions = [
        "Set as simple command (string)",
        "Add labeled command (object form)",
        "Remove labeled command",
        "Remove entirely",
    ];

    let action_sel = Select::new()
        .with_prompt("Action")
        .items(&actions)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    match action_sel {
        0 => {
            let value: String = Input::new().with_prompt("Command").interact_text()?;
            config_set(target, key, &value)?;
        }
        1 => {
            let label: String = Input::new()
                .with_prompt("Label (e.g. build, test, install)")
                .interact_text()?;
            let cmd: String = Input::new().with_prompt("Command").interact_text()?;
            config_add(target, key, &format!("{label}={cmd}"))?;
        }
        2 => {
            // Show labels to pick from
            let json = read_target_config(target)?;
            if let Some(map) = json.get(key).and_then(|v| v.as_object()) {
                let labels: Vec<String> = map.keys().cloned().collect();
                if labels.is_empty() {
                    println!("{key} is not in object form.");
                    return Ok(());
                }
                let label_sel = Select::new()
                    .with_prompt("Select label to remove")
                    .items(&labels)
                    .interact_opt()?
                    .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;
                config_remove(target, key, &labels[label_sel])?;
            } else {
                println!("{key} is not in object form — use 'Remove entirely' instead.");
            }
        }
        3 => {
            config_unset(target, key)?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn interactive_other(target: &ConfigTarget<'_>) -> anyhow::Result<()> {
    let properties: Vec<&str> = if target.kind == ConfigTargetKind::Base {
        ["remoteUser", "shutdownAction", "waitFor"]
            .into_iter()
            .chain(BASE_ONLY_SCALAR_KEYS)
            .collect()
    } else {
        vec!["remoteUser", "shutdownAction", "waitFor"]
    };

    let sel = Select::new()
        .with_prompt("Which property?")
        .items(&properties)
        .default(0)
        .interact_opt()?
        .ok_or_else(|| anyhow::anyhow!("Cancelled"))?;

    let key = properties[sel];

    let json = read_target_config(target)?;
    let current = nested_value(&json, key)
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let prompt = if current.is_empty() {
        key.to_string()
    } else {
        format!("{key} (current: {current}, leave empty to remove)")
    };

    let value: String = Input::new()
        .with_prompt(&prompt)
        .allow_empty(true)
        .interact_text()?;

    if value.is_empty() {
        if !current.is_empty() {
            config_unset(target, key)?;
        }
    } else {
        config_set(target, key, &value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use tempfile::TempDir;

    fn setup_config(content: &str) -> (TempDir, std::path::PathBuf) {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("devcontainer.json");
        fs::write(&config_path, content).unwrap();
        (dir, config_path)
    }

    fn target_for(path: &Path) -> ConfigTarget<'_> {
        ConfigTarget {
            config_path: Some(path),
            config_value: None,
            recipe_path: None,
            kind: ConfigTargetKind::Devcontainer,
        }
    }

    fn base_target_for(path: &Path) -> ConfigTarget<'_> {
        ConfigTarget {
            config_path: Some(path),
            config_value: None,
            recipe_path: None,
            kind: ConfigTargetKind::Base,
        }
    }

    #[test]
    fn test_config_set_string() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        config_set(&target_for(&path), "image", "alpine").unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["image"], "alpine");
    }

    #[test]
    fn test_config_set_number() {
        let (_dir, path) = setup_config(r#"{}"#);
        config_set(&target_for(&path), "shutdownAction", "none").unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["shutdownAction"], "none");
    }

    #[test]
    fn test_config_set_bool() {
        let (_dir, path) = setup_config(r#"{}"#);
        config_set(&target_for(&path), "updateRemoteUserUID", "true").unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["updateRemoteUserUID"], true);
    }

    #[test]
    fn test_config_unset() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu", "remoteUser": "vscode"}"#);
        config_unset(&target_for(&path), "image").unwrap();
        let json = read_config(&path).unwrap();
        assert!(json.get("image").is_none());
        assert_eq!(json["remoteUser"], "vscode");
    }

    #[test]
    fn default_runtime_can_be_persisted_and_reset_with_scalar_config_actions() {
        for runtime in ["docker", "podman", "apple"] {
            let (_dir, path) = setup_config(r#"{"features":{}}"#);

            config_set(&base_target_for(&path), "defaultRuntime", runtime).unwrap();
            let json = read_config(&path).unwrap();
            assert_eq!(json["defaultRuntime"], runtime);

            config_unset(&base_target_for(&path), "defaultRuntime").unwrap();
            let json = read_config(&path).unwrap();
            assert!(json.get("defaultRuntime").is_none());
        }
    }

    #[test]
    fn setting_invalid_default_runtime_is_rejected_without_writing_stale_state() {
        let (_dir, path) = setup_config(r#"{"defaultRuntime":"docker"}"#);

        let err = config_set(&base_target_for(&path), "defaultRuntime", "containerd").unwrap_err();
        let message = err.to_string();

        assert!(message.contains("containerd"), "{message}");
        assert!(message.contains("docker, podman, apple"), "{message}");
        let json = read_config(&path).unwrap();
        assert_eq!(json["defaultRuntime"], "docker");
    }

    #[test]
    fn default_runtime_is_only_written_to_base_config() {
        let (_dir, path) = setup_config(r#"{}"#);

        let err = config_set(&target_for(&path), "defaultRuntime", "apple").unwrap_err();
        let message = err.to_string();

        assert!(message.contains("user-wide dev preference"), "{message}");
        assert!(
            message.contains("dev base config set defaultRuntime"),
            "{message}"
        );
        let json = read_config(&path).unwrap();
        assert!(json.get("defaultRuntime").is_none());
    }

    #[test]
    fn docker_socket_is_only_written_to_base_config() {
        let (_dir, path) = setup_config(r#"{}"#);

        let err =
            config_set(&target_for(&path), "dockerSocket", "/var/run/docker.sock").unwrap_err();
        let message = err.to_string();

        assert!(message.contains("user-wide dev preference"), "{message}");
        assert!(
            message.contains("dev base config set dockerSocket"),
            "{message}"
        );
        let json = read_config(&path).unwrap();
        assert!(json.get("dockerSocket").is_none());
    }

    #[test]
    fn setting_a_relative_or_tilde_docker_socket_is_rejected_without_writing_stale_state() {
        for value in ["var/run/docker.sock", "~/.docker/run/docker.sock"] {
            let (_dir, path) = setup_config(r#"{"dockerSocket":"/var/run/docker.sock"}"#);

            let err = config_set(&base_target_for(&path), "dockerSocket", value).unwrap_err();
            let message = err.to_string();

            assert!(message.contains(value), "{value}: {message}");
            let json = read_config(&path).unwrap();
            assert_eq!(json["dockerSocket"], "/var/run/docker.sock", "{value}");
        }
    }

    #[test]
    fn a_docker_socket_round_trips_through_base_config() {
        let (_dir, path) = setup_config(r#"{"features":{}}"#);

        config_set(
            &base_target_for(&path),
            "dockerSocket",
            "/var/run/docker.sock",
        )
        .unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["dockerSocket"], "/var/run/docker.sock");

        config_unset(&base_target_for(&path), "dockerSocket").unwrap();
        let json = read_config(&path).unwrap();
        assert!(json.get("dockerSocket").is_none());
    }

    #[test]
    fn each_base_only_key_points_at_an_example_of_its_own_value() {
        let default_runtime = base_only_scope_error(DEFAULT_RUNTIME_PROPERTY).to_string();
        let docker_socket = base_only_scope_error(DOCKER_SOCKET_PROPERTY).to_string();

        assert!(
            default_runtime.contains("dev base config set defaultRuntime <docker|podman|apple>"),
            "{default_runtime}"
        );
        assert!(
            docker_socket.contains("dev base config set dockerSocket <path>"),
            "{docker_socket}"
        );
        assert!(
            !docker_socket.contains("<docker|podman|apple>"),
            "a path key must not be offered a runtime name: {docker_socket}"
        );
        let timeout = base_only_scope_error(OP_TIMEOUT_PROPERTY).to_string();
        assert!(
            timeout.contains("dev base config set secrets.opTimeoutSeconds <seconds>"),
            "{timeout}"
        );
        let fallback = base_only_scope_error(SECRETS_FALLBACK_PROPERTY).to_string();
        assert!(
            fallback.contains("dev base config set secrets.fallback <true|false>"),
            "{fallback}"
        );
    }

    #[test]
    fn the_secret_settings_are_base_scope_only_and_land_where_the_reader_looks() {
        let home = TempDir::new().unwrap();
        let path = home.path().join("base/devcontainer.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"features":{}}"#).unwrap();
        let dev_home = crate::util::paths::DevHome::at(home.path());

        for (key, example) in [
            ("secrets.fallback", "<true|false>"),
            ("secrets.opTimeoutSeconds", "<seconds>"),
        ] {
            let value = if key == "secrets.fallback" {
                "true"
            } else {
                "45"
            };
            let refused = config_set(&target_for(&path), key, value)
                .expect_err("a project must not set a base-only secret setting")
                .to_string();
            assert!(
                refused.contains(&format!("dev base config set {key} {example}")),
                "{refused}"
            );
        }
        assert!(
            read_config(&path).unwrap().get("secrets").is_none(),
            "a refused set must write nothing"
        );

        config_set(&base_target_for(&path), "secrets.opTimeoutSeconds", "45").unwrap();
        config_set(&base_target_for(&path), "secrets.fallback", "true").unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["secrets"]["opTimeoutSeconds"], 45, "{json}");
        let (settings, warnings) = crate::runtime::secret_settings_in(&dev_home);
        assert!(settings.fallback, "{json}");
        assert_eq!(settings.op_timeout, std::time::Duration::from_secs(45));
        assert!(warnings.is_empty(), "{warnings:?}");

        config_unset(&base_target_for(&path), "secrets.opTimeoutSeconds").unwrap();
        config_unset(&base_target_for(&path), "secrets.fallback").unwrap();
        let (settings, _) = crate::runtime::secret_settings_in(&dev_home);
        assert_eq!(
            settings,
            crate::devcontainer::secrets::SecretSettings::default()
        );
    }

    #[test]
    fn setting_a_bad_secret_setting_is_rejected_without_writing() {
        let home = TempDir::new().unwrap();
        let path = home.path().join("base/devcontainer.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"features":{}}"#).unwrap();
        config_set(&base_target_for(&path), "secrets.opTimeoutSeconds", "12").unwrap();
        let before = fs::read(&path).unwrap();

        for (key, value) in [
            ("secrets.opTimeoutSeconds", "0"),
            ("secrets.opTimeoutSeconds", "-1"),
            ("secrets.opTimeoutSeconds", "abc"),
            ("secrets.opTimeoutSeconds", "1.5"),
            ("secrets.fallback", "yes"),
        ] {
            let err = config_set(&base_target_for(&path), key, value)
                .expect_err(value)
                .to_string();
            assert!(err.contains(key), "{err}");
            assert!(err.contains(&format!("'{value}'")), "{err}");
            assert_eq!(fs::read(&path).unwrap(), before, "{key}={value} wrote");
        }
    }

    /// The scope guard for the relay grant. It is not the fix — a
    /// hand-written devcontainer.json never passes through `dev config set`
    /// — but a project must not be able to write the key through the CLI
    /// either, and the base write has to land where the base config reader
    /// looks rather than as a top-level key with a dot in its name.
    #[test]
    fn the_relay_grant_is_base_scope_only_and_lands_where_the_reader_looks() {
        let home = TempDir::new().unwrap();
        let path = home.path().join("base/devcontainer.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"features":{}}"#).unwrap();

        let refused = config_set(&target_for(&path), "sshAgent.allowRelay", "true")
            .expect_err("a project must not be able to grant itself the SSH agent")
            .to_string();
        assert!(
            refused.contains("dev base config set sshAgent.allowRelay <true|false>"),
            "{refused}"
        );
        assert!(
            read_config(&path).unwrap().get("sshAgent").is_none(),
            "a refused set must write nothing"
        );

        config_set(&base_target_for(&path), "sshAgent.allowRelay", "true").unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["sshAgent"]["allowRelay"], true, "{json}");
        assert!(
            crate::runtime::ssh_agent_relay_allowed_in(&crate::util::paths::DevHome::at(
                home.path()
            )),
            "what the CLI wrote must be what the permission reader reads: {json}"
        );

        config_unset(&base_target_for(&path), "sshAgent.allowRelay").unwrap();
        assert!(
            !crate::runtime::ssh_agent_relay_allowed_in(&crate::util::paths::DevHome::at(
                home.path()
            )),
            "unsetting the grant must withdraw it"
        );
    }

    #[test]
    fn both_base_key_lists_offer_docker_socket() {
        assert!(BASE_ONLY_SCALAR_KEYS.contains(&DEFAULT_RUNTIME_PROPERTY));
        assert!(BASE_ONLY_SCALAR_KEYS.contains(&DOCKER_SOCKET_PROPERTY));

        // `config_list` and `interactive_other` only ever append
        // `BASE_ONLY_SCALAR_KEYS` onto the base arm; the non-base arm is this
        // fixed list with no chain at all, so it can never pick either key up.
        let non_base_scalar_keys = ["name", "image", "remoteUser", "shutdownAction", "waitFor"];
        assert!(!non_base_scalar_keys.contains(&DEFAULT_RUNTIME_PROPERTY));
        assert!(!non_base_scalar_keys.contains(&DOCKER_SOCKET_PROPERTY));
    }

    #[test]
    fn test_config_unset_missing() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        // Should not error, just print "not found"
        config_unset(&target_for(&path), "nonexistent").unwrap();
    }

    #[test]
    fn test_config_add_feature() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        config_add(
            &target_for(&path),
            "features",
            "ghcr.io/devcontainers/features/node",
        )
        .unwrap();
        let json = read_config(&path).unwrap();
        assert!(json["features"]["ghcr.io/devcontainers/features/node"].is_object());
    }

    #[test]
    fn test_config_add_port() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        config_add(&target_for(&path), "forwardPorts", "3000").unwrap();
        config_add(&target_for(&path), "forwardPorts", "8080").unwrap();
        let json = read_config(&path).unwrap();
        let ports = json["forwardPorts"].as_array().unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0], 3000);
        assert_eq!(ports[1], 8080);
    }

    #[test]
    fn test_config_add_port_duplicate() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        config_add(&target_for(&path), "forwardPorts", "3000").unwrap();
        config_add(&target_for(&path), "forwardPorts", "3000").unwrap();
        config_add(&target_for(&path), "forwardPorts", "3011:3000").unwrap();
        config_add(&target_for(&path), "forwardPorts", "3011:3000").unwrap();
        let json = read_config(&path).unwrap();
        let ports = json["forwardPorts"].as_array().unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0], 3000);
        assert_eq!(ports[1], "3011:3000");
    }

    #[test]
    fn test_config_add_port_mapping() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        config_add(&target_for(&path), "forwardPorts", "3000").unwrap();
        config_add(&target_for(&path), "forwardPorts", "3011:3000").unwrap();
        let json = read_config(&path).unwrap();
        let ports = json["forwardPorts"].as_array().unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0], 3000);
        assert_eq!(ports[1], "3011:3000");
    }

    #[test]
    fn test_config_remove_port_mapping() {
        let (_dir, path) = setup_config(r#"{"forwardPorts": [3000, "3011:3000"]}"#);
        config_remove(&target_for(&path), "forwardPorts", "3011:3000").unwrap();
        let json = read_config(&path).unwrap();
        let ports = json["forwardPorts"].as_array().unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0], 3000);
    }

    #[test]
    fn test_config_add_env() {
        let (_dir, path) = setup_config(r#"{}"#);
        config_add(&target_for(&path), "remoteEnv", "NODE_ENV=development").unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["remoteEnv"]["NODE_ENV"], "development");
    }

    #[test]
    fn test_config_add_mount() {
        let (_dir, path) = setup_config(r#"{}"#);
        config_add(
            &target_for(&path),
            "mounts",
            "source=mydata,target=/data,type=volume",
        )
        .unwrap();
        let json = read_config(&path).unwrap();
        let mounts = json["mounts"].as_array().unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0], "source=mydata,target=/data,type=volume");
    }

    #[test]
    fn test_config_remove_feature() {
        let (_dir, path) = setup_config(
            r#"{"features": {"ghcr.io/devcontainers/features/node": {}, "ghcr.io/devcontainers/features/python": {}}}"#,
        );
        config_remove(
            &target_for(&path),
            "features",
            "ghcr.io/devcontainers/features/node",
        )
        .unwrap();
        let json = read_config(&path).unwrap();
        let features = json["features"].as_object().unwrap();
        assert_eq!(features.len(), 1);
        assert!(features.contains_key("ghcr.io/devcontainers/features/python"));
    }

    #[test]
    fn test_config_remove_port() {
        let (_dir, path) = setup_config(r#"{"forwardPorts": [3000, 8080]}"#);
        config_remove(&target_for(&path), "forwardPorts", "3000").unwrap();
        let json = read_config(&path).unwrap();
        let ports = json["forwardPorts"].as_array().unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0], 8080);
    }

    #[test]
    fn test_config_remove_env() {
        let (_dir, path) =
            setup_config(r#"{"remoteEnv": {"NODE_ENV": "development", "DEBUG": "1"}}"#);
        config_remove(&target_for(&path), "remoteEnv", "NODE_ENV").unwrap();
        let json = read_config(&path).unwrap();
        let env = json["remoteEnv"].as_object().unwrap();
        assert_eq!(env.len(), 1);
        assert!(env.contains_key("DEBUG"));
    }

    #[test]
    fn test_config_add_lifecycle_creates_object() {
        let (_dir, path) = setup_config(r#"{}"#);
        config_add(
            &target_for(&path),
            "postCreateCommand",
            "build=npm run build",
        )
        .unwrap();
        let json = read_config(&path).unwrap();
        let obj = json["postCreateCommand"].as_object().unwrap();
        assert_eq!(obj["build"], "npm run build");
    }

    #[test]
    fn test_config_add_lifecycle_merges_into_existing_object() {
        let (_dir, path) = setup_config(r#"{"postCreateCommand": {"build": "npm run build"}}"#);
        config_add(&target_for(&path), "postCreateCommand", "test=npm test").unwrap();
        let json = read_config(&path).unwrap();
        let obj = json["postCreateCommand"].as_object().unwrap();
        assert_eq!(obj["build"], "npm run build");
        assert_eq!(obj["test"], "npm test");
    }

    #[test]
    fn test_config_add_lifecycle_converts_string_to_object() {
        let (_dir, path) = setup_config(r#"{"postCreateCommand": "npm install"}"#);
        config_add(
            &target_for(&path),
            "postCreateCommand",
            "build=npm run build",
        )
        .unwrap();
        let json = read_config(&path).unwrap();
        let obj = json["postCreateCommand"].as_object().unwrap();
        // Original string moved under "default" key
        assert_eq!(obj["default"], "npm install");
        assert_eq!(obj["build"], "npm run build");
    }

    #[test]
    fn test_config_add_lifecycle_converts_array_to_object() {
        let (_dir, path) =
            setup_config(r#"{"postCreateCommand": ["npm install", "npm run build"]}"#);
        config_add(&target_for(&path), "postCreateCommand", "test=npm test").unwrap();
        let json = read_config(&path).unwrap();
        let obj = json["postCreateCommand"].as_object().unwrap();
        // Original array moved under "default" key
        assert!(obj["default"].is_array());
        assert_eq!(obj["test"], "npm test");
    }

    #[test]
    fn test_config_remove_lifecycle_label() {
        let (_dir, path) = setup_config(
            r#"{"postCreateCommand": {"build": "npm run build", "test": "npm test", "lint": "npm run lint"}}"#,
        );
        config_remove(&target_for(&path), "postCreateCommand", "test").unwrap();
        let json = read_config(&path).unwrap();
        let obj = json["postCreateCommand"].as_object().unwrap();
        assert_eq!(obj.len(), 2);
        assert!(!obj.contains_key("test"));
    }

    #[test]
    fn test_config_remove_lifecycle_simplifies_single_entry() {
        let (_dir, path) = setup_config(
            r#"{"postCreateCommand": {"build": "npm run build", "test": "npm test"}}"#,
        );
        config_remove(&target_for(&path), "postCreateCommand", "test").unwrap();
        let json = read_config(&path).unwrap();
        // Should simplify to the remaining value directly
        assert_eq!(json["postCreateCommand"], "npm run build");
    }

    #[test]
    fn test_config_remove_lifecycle_string_errors() {
        let (_dir, path) = setup_config(r#"{"postCreateCommand": "npm install"}"#);
        let result = config_remove(&target_for(&path), "postCreateCommand", "default");
        assert!(result.is_err());
    }

    #[test]
    fn test_config_add_lifecycle_without_equals_errors() {
        let (_dir, path) = setup_config(r#"{}"#);
        let result = config_add(&target_for(&path), "postCreateCommand", "npm install");
        assert!(result.is_err());
    }

    #[test]
    fn test_config_set_lifecycle_as_string() {
        // set still works as simple string
        let (_dir, path) = setup_config(r#"{}"#);
        config_set(&target_for(&path), "postCreateCommand", "npm install").unwrap();
        let json = read_config(&path).unwrap();
        assert_eq!(json["postCreateCommand"], "npm install");
    }

    #[test]
    fn test_config_list_lifecycle_object() {
        let (_dir, path) = setup_config(
            r#"{"postCreateCommand": {"build": "npm run build", "test": "npm test"}}"#,
        );
        // Just verify it doesn't error
        config_list(&target_for(&path)).unwrap();
    }

    #[test]
    fn test_config_list_lifecycle_array() {
        let (_dir, path) =
            setup_config(r#"{"postCreateCommand": ["npm install", "npm run build"]}"#);
        config_list(&target_for(&path)).unwrap();
    }

    #[test]
    fn test_config_add_scalar_errors() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        let result = config_add(&target_for(&path), "image", "alpine");
        assert!(result.is_err());
    }

    #[test]
    fn test_config_remove_scalar_errors() {
        let (_dir, path) = setup_config(r#"{"image": "ubuntu"}"#);
        let result = config_remove(&target_for(&path), "image", "ubuntu");
        assert!(result.is_err());
    }

    #[test]
    fn test_config_list() {
        let (_dir, path) = setup_config(
            r#"{
                "image": "ubuntu",
                "remoteUser": "vscode",
                "features": {"ghcr.io/devcontainers/features/node": {}},
                "forwardPorts": [3000, 8080],
                "remoteEnv": {"NODE_ENV": "development"},
                "postCreateCommand": "npm install"
            }"#,
        );
        // Just verify it doesn't error
        config_list(&target_for(&path)).unwrap();
    }

    // --- Recipe persistence tests ---

    fn setup_recipe(config_content: &str) -> (TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("devcontainer.json");
        let recipe_path = dir.path().join("recipe.json");
        fs::write(&config_path, config_content).unwrap();
        let recipe = Recipe {
            global_template: "test".to_string(),
            features: Vec::new(),
            options: HashMap::new(),
            customizations: Value::Object(serde_json::Map::new()),
            generated: BTreeMap::new(),
        };
        recipe.write_to(&recipe_path).unwrap();
        (dir, config_path, recipe_path)
    }

    fn recipe_target<'a>(config_value: Value, recipe_path: &'a Path) -> ConfigTarget<'a> {
        ConfigTarget {
            config_path: None,
            config_value: Some(config_value),
            recipe_path: Some(recipe_path),
            kind: ConfigTargetKind::Devcontainer,
        }
    }

    #[test]
    fn test_recipe_persistence_set_does_not_write_composed_config() {
        let (_dir, config_path, recipe_path) = setup_recipe(r#"{"image": "ubuntu"}"#);
        let before = fs::read_to_string(&config_path).unwrap();
        let target = recipe_target(serde_json::json!({"image": "ubuntu"}), &recipe_path);
        config_set(&target, "remoteUser", "vscode").unwrap();

        assert_eq!(fs::read_to_string(&config_path).unwrap(), before);

        // Verify recipe customizations
        let recipe = Recipe::from_path(&recipe_path).unwrap();
        assert_eq!(recipe.customizations["remoteUser"], "vscode");
    }

    #[test]
    fn test_recipe_persistence_unset() {
        let (_dir, _config_path, recipe_path) = setup_recipe(r#"{"remoteUser": "vscode"}"#);
        let target = recipe_target(serde_json::json!({"remoteUser": "vscode"}), &recipe_path);

        // First set via recipe, then unset
        config_set(&target, "remoteUser", "developer").unwrap();
        config_unset(&target, "remoteUser").unwrap();

        let recipe = Recipe::from_path(&recipe_path).unwrap();
        assert!(recipe.customizations.get("remoteUser").is_none());
    }

    #[test]
    fn test_recipe_persistence_add_port() {
        let (_dir, config_path, recipe_path) = setup_recipe(r#"{"forwardPorts": [3000]}"#);
        let before = fs::read_to_string(&config_path).unwrap();
        let target = recipe_target(serde_json::json!({"forwardPorts": [3000]}), &recipe_path);
        config_add(&target, "forwardPorts", "9090").unwrap();

        assert_eq!(fs::read_to_string(&config_path).unwrap(), before);

        // Verify recipe customizations has only the addition
        let recipe = Recipe::from_path(&recipe_path).unwrap();
        let recipe_ports = recipe.customizations["forwardPorts"].as_array().unwrap();
        assert_eq!(recipe_ports.len(), 1);
        assert_eq!(recipe_ports[0], 9090);
    }

    #[test]
    fn test_recipe_persistence_add_env() {
        let (_dir, _config_path, recipe_path) = setup_recipe(r#"{}"#);
        let target = recipe_target(serde_json::json!({}), &recipe_path);
        config_add(&target, "remoteEnv", "MY_VAR=hello").unwrap();

        let recipe = Recipe::from_path(&recipe_path).unwrap();
        assert_eq!(recipe.customizations["remoteEnv"]["MY_VAR"], "hello");
    }

    #[test]
    fn test_recipe_persistence_remove_from_customizations() {
        let (_dir, _config_path, recipe_path) = setup_recipe(r#"{"forwardPorts": [3000]}"#);
        let target = recipe_target(serde_json::json!({"forwardPorts": [3000]}), &recipe_path);
        // Add then remove
        config_add(&target, "forwardPorts", "9090").unwrap();
        config_remove(&target, "forwardPorts", "9090").unwrap();

        let recipe = Recipe::from_path(&recipe_path).unwrap();
        let recipe_ports = recipe.customizations["forwardPorts"].as_array().unwrap();
        assert!(recipe_ports.is_empty());
    }
}
