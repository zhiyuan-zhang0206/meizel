use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Encodes a string matching Python `json.dumps(s, ensure_ascii=True)`.
pub fn py_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Debug)]
pub enum PyJson {
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<PyJson>),
    Obj(BTreeMap<String, PyJson>),
}

fn write_pretty(val: &PyJson, depth: usize, out: &mut String) {
    match val {
        PyJson::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        PyJson::Int(i) => {
            let _ = write!(out, "{i}");
        }
        PyJson::Str(s) => out.push_str(&py_json_str(s)),
        PyJson::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let indent = "  ".repeat(depth + 1);
            let close = "  ".repeat(depth);
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&indent);
                write_pretty(item, depth + 1, out);
            }
            out.push('\n');
            out.push_str(&close);
            out.push(']');
        }
        PyJson::Obj(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let indent = "  ".repeat(depth + 1);
            let close = "  ".repeat(depth);
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&indent);
                out.push_str(&py_json_str(k));
                out.push_str(": ");
                write_pretty(v, depth + 1, out);
            }
            out.push('\n');
            out.push_str(&close);
            out.push('}');
        }
    }
}

/// Formats `PyJson` identically to Python `json.dumps(val, indent=2, sort_keys=True)`.
pub fn format_pretty(val: &PyJson) -> String {
    let mut out = String::new();
    write_pretty(val, 0, &mut out);
    out
}
