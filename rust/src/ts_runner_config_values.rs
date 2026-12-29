//! Resolve ordered config objects and their local, statically imported spreads.

use super::*;

type Fields = Vec<(String, Value)>;

pub(super) struct ConfigValues<'a> {
    universe: &'a Universe,
    scan: &'a TypeScriptDependencies,
    package: &'a str,
    native: bool,
    pub inputs: BTreeSet<String>,
    pub sources: BTreeSet<String>,
    active: BTreeSet<String>,
    expanded: BTreeMap<String, Fields>,
}

impl<'a> ConfigValues<'a> {
    pub(super) fn new(
        universe: &'a Universe,
        scan: &'a TypeScriptDependencies,
        package: &'a str,
        native: bool,
    ) -> Self {
        Self {
            universe,
            scan,
            package,
            native,
            inputs: BTreeSet::new(),
            sources: BTreeSet::new(),
            active: BTreeSet::new(),
            expanded: BTreeMap::new(),
        }
    }

    pub(super) fn load(&mut self, path: &str) -> DiscoveryResult<Map<String, Value>> {
        self.module(path, 32)
            .map(|values| values.into_iter().collect())
    }

    fn import_path(&self, importer: &str, spec: &str) -> DiscoveryResult<String> {
        let target = join(parent_of(importer), spec)?;
        if self.universe.files.contains(&target) {
            return Ok(target);
        }
        let mut candidates = CONFIG_EXTENSIONS
            .iter()
            .flat_map(|ext| [format!("{target}{ext}"), format!("{target}/index{ext}")])
            .filter(|name| self.universe.files.contains(name));
        let found = candidates.next().ok_or("missing-runner-input")?;
        if candidates.next().is_some() {
            return Err(UNSUPPORTED);
        }
        Ok(found)
    }

    fn module(&mut self, path: &str, depth: u8) -> DiscoveryResult<Fields> {
        if let Some(fields) = self.expanded.get(path) {
            return Ok(fields.clone());
        }
        if depth == 0 || !self.active.insert(path.to_owned()) {
            return Err(UNSUPPORTED);
        }
        let result = self.read_module(path, depth - 1);
        self.active.remove(path);
        if let Ok(fields) = &result {
            self.sources.insert(path.to_owned());
            self.expanded.insert(path.to_owned(), fields.clone());
        }
        result
    }

    fn read_module(&mut self, path: &str, depth: u8) -> DiscoveryResult<Fields> {
        self.inputs.insert(path.to_owned());
        let facts = self.scan.runner_facts.get(path).ok_or(UNSUPPORTED)?;
        for spec in &facts.config_imports {
            self.inputs.insert(self.import_path(path, spec)?);
        }
        if !self.native && !facts.config_runtime_safe {
            return Err(UNSUPPORTED);
        }
        let options = facts.config_options.as_ref().ok_or(UNSUPPORTED)?;
        self.fields(options, path, depth)
    }

    fn fields(&mut self, value: &Value, path: &str, depth: u8) -> DiscoveryResult<Fields> {
        if depth == 0 {
            return Err(UNSUPPORTED);
        }
        if let Some(import) = value.get("$import").and_then(Value::as_array) {
            let [spec, name] = import.as_slice() else {
                return Err(UNSUPPORTED);
            };
            if name.as_str() != Some("default") {
                return Err(UNSUPPORTED);
            }
            let target = self.import_path(path, spec.as_str().ok_or(UNSUPPORTED)?)?;
            if value.get("$members").is_none() {
                return self.module(&target, depth - 1);
            }
            let member = self.imported_member(value, &target, depth - 1)?;
            if let Some(entries) = member.get("$aliasObject") {
                return serde_json::from_value(entries.clone()).map_err(|_| UNSUPPORTED);
            }
            return member
                .as_object()
                .map(|map| {
                    map.iter()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect()
                })
                .ok_or(UNSUPPORTED);
        }
        let entries = value
            .get("$object")
            .and_then(Value::as_array)
            .ok_or(UNSUPPORTED)?;
        let mut fields = Vec::new();
        for entry in entries {
            let [key, value] = entry.as_array().map(Vec::as_slice).ok_or(UNSUPPORTED)? else {
                return Err(UNSUPPORTED);
            };
            if key.is_null() {
                for (key, value) in self.fields(value, path, depth - 1)? {
                    set(&mut fields, key, value);
                }
                continue;
            }
            let key = key.as_str().ok_or(UNSUPPORTED)?;
            let value = if key == "alias" && value.get("$object").is_some() {
                json!({"$aliasObject": self.fields(value, path, depth - 1)?})
            } else {
                self.value(value, path, depth - 1)
            };
            set(&mut fields, key.to_owned(), value);
        }
        Ok(fields)
    }

    fn imported_member(
        &mut self,
        value: &Value,
        target: &str,
        depth: u8,
    ) -> DiscoveryResult<Value> {
        let mut value_object = Value::Object(self.module(target, depth)?.into_iter().collect());
        for member in value
            .get("$members")
            .and_then(Value::as_array)
            .ok_or(UNSUPPORTED)?
        {
            let name = member.as_str().ok_or(UNSUPPORTED)?;
            value_object = value_object
                .get_mut(name)
                .map(std::mem::take)
                .ok_or(UNSUPPORTED)?;
        }
        Ok(value_object)
    }

    fn value(&mut self, value: &Value, path: &str, depth: u8) -> Value {
        if depth == 0 {
            return Value::Null;
        }
        if let Some(anchor) = value.get("$configPath").and_then(Value::as_str) {
            return join(parent_of(path), anchor)
                .map_or(Value::Null, |path| json!({"$repoPath":path}));
        }
        if let Some(anchor) = value.get("$cwdPath").and_then(Value::as_str) {
            return join(self.package, anchor)
                .map_or(Value::Null, |path| json!({"$repoPath":path}));
        }
        if value.get("$configFile").is_some() {
            return json!({"$repoPath": path});
        }
        if let Some(import) = value.get("$import").and_then(Value::as_array) {
            if let [spec, name] = import.as_slice()
                && let Some(spec) = spec.as_str()
                && let Ok(path) = self.import_path(path, spec)
            {
                if value.get("$members").is_some() {
                    return if name.as_str() == Some("default") {
                        self.imported_member(value, &path, depth - 1)
                            .unwrap_or(Value::Null)
                    } else {
                        Value::Null
                    };
                }
                return json!({"$localImport":path});
            }
            return Value::Null;
        }
        if value.get("$object").is_some() {
            return self
                .fields(value, path, depth - 1)
                .map_or(Value::Null, |fields| {
                    Value::Object(fields.into_iter().collect())
                });
        }
        match value {
            Value::Array(values) => Value::Array(
                values
                    .iter()
                    .map(|value| self.value(value, path, depth - 1))
                    .collect(),
            ),
            // Tags (regex, plugin, literal null) retain their identity. Plugin arguments
            // still need their ordinary option objects projected from ordered fields.
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, value)| (key.clone(), self.value(value, path, depth - 1)))
                    .collect(),
            ),
            _ => value.clone(),
        }
    }
}

pub(super) fn set(fields: &mut Fields, key: String, value: Value) {
    if let Some((_, previous)) = fields.iter_mut().find(|(name, _)| *name == key) {
        *previous = value;
    } else {
        fields.push((key, value));
    }
}
