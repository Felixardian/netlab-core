//! Split from `mod.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

// ---------------------------------------------------------------------
// Ordered document values (ui_nodes.go uiNodeObject/uiNodeNumber)

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    /// A JSON number exactly as written.
    Num(String),
    Str(String),
    List(Vec<Value>),
    Object(Object),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Object {
    pub entries: Vec<(String, Value)>,
}

impl Object {
    pub(crate) fn new() -> Self {
        Object {
            entries: Vec::new(),
        }
    }

    pub(crate) fn of(pairs: Vec<(&str, Value)>) -> Self {
        let mut object = Object::new();
        for (key, value) in pairs {
            object.set(key, value);
        }
        object
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.entries
            .iter_mut()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn set(&mut self, key: &str, value: Value) {
        if let Some(slot) = self.get_mut(key) {
            *slot = value;
        } else {
            self.entries.push((key.to_string(), value));
        }
    }

    pub(crate) fn remove(&mut self, key: &str) {
        self.entries.retain(|(name, _)| name != key);
    }

    pub(crate) fn keys(&self) -> Vec<String> {
        self.entries.iter().map(|(name, _)| name.clone()).collect()
    }

    pub(crate) fn text(&self, key: &str) -> &str {
        match self.get(key) {
            Some(Value::Str(text)) => text,
            _ => "",
        }
    }

    pub(crate) fn object(&self, key: &str) -> Option<&Object> {
        match self.get(key) {
            Some(Value::Object(object)) => Some(object),
            _ => None,
        }
    }

    pub(crate) fn list(&self, key: &str) -> &[Value] {
        match self.get(key) {
            Some(Value::List(list)) => list,
            _ => &[],
        }
    }

    /// Fails only when the key holds something other than a list
    /// (absent and null count as no list).
    pub(crate) fn optional_list(&self, key: &str) -> Option<&[Value]> {
        match self.get(key) {
            None | Some(Value::Null) => Some(&[]),
            Some(Value::List(list)) => Some(list),
            _ => None,
        }
    }

    /// A value writers give as text, a number or a switch
    /// (ui_nodes_scheme.go scalar).
    pub(crate) fn scalar(&self, key: &str) -> String {
        match self.get(key) {
            Some(Value::Str(text)) => text.trim().to_string(),
            Some(Value::Num(number)) => number.clone(),
            Some(Value::Bool(value)) => value.to_string(),
            _ => String::new(),
        }
    }

    pub(crate) fn truthy(&self, key: &str) -> bool {
        link::truthy(&self.scalar(key))
    }

    pub(crate) fn retagged(&self, tag: &str) -> Object {
        let mut copied = self.clone();
        copied.set("tag", Value::Str(tag.to_string()));
        copied
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Value::Str(text.to_string())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Value::Str(text)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Value::Bool(value)
    }
}

impl From<Object> for Value {
    fn from(object: Object) -> Self {
        Value::Object(object)
    }
}

impl From<Vec<Value>> for Value {
    fn from(list: Vec<Value>) -> Self {
        Value::List(list)
    }
}

pub(crate) fn int_value(value: i64) -> Value {
    Value::Num(value.to_string())
}

/// Equality without regard to object key order (uiNodeEqual). Numbers
/// compare as written, like the Go string-backed number type.
pub(crate) fn value_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Object(a), Value::Object(b)) => {
            a.entries.len() == b.entries.len()
                && a.entries
                    .iter()
                    .all(|(key, item)| b.get(key).is_some_and(|other| value_equal(item, other)))
        }
        (Value::List(a), Value::List(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|(item, other)| value_equal(item, other))
        }
        _ => left == right,
    }
}

/// Whether two nodes differ in nothing but their name (uiNodeSame).
pub(crate) fn node_same(left: &Object, right: &Object) -> bool {
    let count = |node: &Object| {
        if node.get("tag").is_some() {
            node.entries.len() - 1
        } else {
            node.entries.len()
        }
    };
    if count(left) != count(right) {
        return false;
    }
    left.entries.iter().all(|(key, item)| {
        key == "tag" || right.get(key).is_some_and(|other| value_equal(item, other))
    })
}

// ---------------------------------------------------------------------
// JSON reader/writer (comments + trailing commas, exact numbers)

pub(crate) const MAX_DEPTH: usize = 512;

pub(crate) struct Reader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn syntax<T>(&self, content: &str, message: &str) -> UiResult<T> {
        // uiNodeSyntaxError: row/column of the error offset.
        let offset = self.pos.min(content.len());
        let prefix = &content[..offset];
        let row = prefix.matches('\n').count() + 1;
        let column = prefix.len() - prefix.rfind('\n').map_or(0, |index| index + 1);
        err(format!("row {row}, column {column}: {message}"))
    }

    pub(crate) fn skip_space(&mut self) {
        loop {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if self.bytes[self.pos..].starts_with(b"/*") {
                match self.bytes[self.pos + 2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                {
                    Some(end) => self.pos += end + 4,
                    None => self.pos = self.bytes.len(),
                }
            } else {
                break;
            }
        }
    }

    pub(crate) fn peek(&mut self) -> Option<u8> {
        self.skip_space();
        self.bytes.get(self.pos).copied()
    }

    pub(crate) fn value(&mut self, content: &str, depth: usize) -> UiResult<Value> {
        match self.peek() {
            None => self.syntax(content, "unexpected end of JSON input"),
            Some(b'{') => {
                if depth >= MAX_DEPTH {
                    return err("JSON document is nested too deeply");
                }
                self.pos += 1;
                let mut object = Object::new();
                loop {
                    match self.peek() {
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Value::Object(object));
                        }
                        Some(b'"') => {
                            let key = self.string(content)?;
                            if self.peek() != Some(b':') {
                                return self.syntax(content, "expected ':' after object key");
                            }
                            self.pos += 1;
                            let item = self.value(content, depth + 1)?;
                            object.set(&key, item);
                            match self.peek() {
                                Some(b',') => self.pos += 1,
                                Some(b'}') => {}
                                _ => return self.syntax(content, "expected ',' or '}' in object"),
                            }
                        }
                        _ => return self.syntax(content, "expected object key"),
                    }
                }
            }
            Some(b'[') => {
                if depth >= MAX_DEPTH {
                    return err("JSON document is nested too deeply");
                }
                self.pos += 1;
                let mut list = Vec::new();
                loop {
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Value::List(list));
                        }
                        None => return self.syntax(content, "unexpected end of JSON input"),
                        _ => {
                            list.push(self.value(content, depth + 1)?);
                            match self.peek() {
                                Some(b',') => self.pos += 1,
                                Some(b']') => {}
                                _ => return self.syntax(content, "expected ',' or ']' in array"),
                            }
                        }
                    }
                }
            }
            Some(b'"') => Ok(Value::Str(self.string(content)?)),
            Some(b't') => self.literal(content, "true", Value::Bool(true)),
            Some(b'f') => self.literal(content, "false", Value::Bool(false)),
            Some(b'n') => self.literal(content, "null", Value::Null),
            Some(byte) if byte == b'-' || byte.is_ascii_digit() => self.number(content),
            Some(_) => self.syntax(content, "unexpected character in JSON input"),
        }
    }

    pub(crate) fn literal(&mut self, content: &str, text: &str, value: Value) -> UiResult<Value> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(value)
        } else {
            self.syntax(content, "invalid literal in JSON input")
        }
    }

    pub(crate) fn number(&mut self, content: &str) -> UiResult<Value> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(byte) if byte.is_ascii_digit() => {
                while self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|byte| byte.is_ascii_digit())
                {
                    self.pos += 1;
                }
            }
            _ => return self.syntax(content, "invalid number in JSON input"),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                return self.syntax(content, "invalid number in JSON input");
            }
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                return self.syntax(content, "invalid number in JSON input");
            }
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                self.pos += 1;
            }
        }
        Ok(Value::Num(content[start..self.pos].to_string()))
    }

    pub(crate) fn string(&mut self, content: &str) -> UiResult<String> {
        // Caller checked the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return self.syntax(content, "unterminated string in JSON input");
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&escape) = self.bytes.get(self.pos) else {
                        return self.syntax(content, "unterminated string in JSON input");
                    };
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4(content)?;
                            if (0xD800..0xDC00).contains(&first) {
                                // High surrogate: pair with a following
                                // \uDC00-\uDFFF, else U+FFFD (Go decoder).
                                let saved = self.pos;
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    if let Ok(second) = self.hex4(content) {
                                        if (0xDC00..0xE000).contains(&second) {
                                            let code = 0x10000
                                                + ((first - 0xD800) << 10)
                                                + (second - 0xDC00);
                                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                                            continue;
                                        }
                                    }
                                    self.pos = saved;
                                }
                                out.push('\u{FFFD}');
                            } else if (0xDC00..0xE000).contains(&first) {
                                out.push('\u{FFFD}');
                            } else {
                                out.push(char::from_u32(first).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return self.syntax(content, "invalid escape in JSON string"),
                    }
                }
                0x00..=0x1F => {
                    return self.syntax(content, "control character in JSON string");
                }
                _ => {
                    // Copy one UTF-8 scalar; content is a &str.
                    let rest = &content[self.pos..];
                    let ch = rest.chars().next().unwrap_or('\u{FFFD}');
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    pub(crate) fn hex4(&mut self, content: &str) -> UiResult<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return self.syntax(content, "invalid \\u escape in JSON string");
            };
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return self.syntax(content, "invalid \\u escape in JSON string"),
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }
}

pub(crate) fn decode(content: &str) -> UiResult<Value> {
    let mut reader = Reader {
        bytes: content.as_bytes(),
        pos: 0,
    };
    let value = reader.value(content, 0)?;
    if reader.peek().is_some() {
        return reader.syntax(content, "unexpected content after the JSON document");
    }
    Ok(value)
}

pub(crate) fn decode_object(content: &str) -> UiResult<Object> {
    match decode(content)? {
        Value::Object(object) => Ok(object),
        _ => err("a JSON object is required"),
    }
}

pub(crate) fn write_string(out: &mut String, text: &str) {
    // Go encoding/json with SetEscapeHTML(false): U+2028/U+2029 are
    // still escaped.
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

pub(crate) fn write_value(out: &mut String, value: &Value, indent: bool, depth: usize) {
    let line = |out: &mut String, depth: usize| {
        if indent {
            out.push('\n');
            for _ in 0..depth {
                out.push_str("  ");
            }
        }
    };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Value::Num(number) => out.push_str(number),
        Value::Str(text) => write_string(out, text),
        Value::Object(object) => {
            if object.entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (index, (key, item)) in object.entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                write_string(out, key);
                out.push(':');
                if indent {
                    out.push(' ');
                }
                write_value(out, item, indent, depth + 1);
            }
            line(out, depth);
            out.push('}');
        }
        Value::List(list) => {
            if list.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (index, item) in list.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                write_value(out, item, indent, depth + 1);
            }
            line(out, depth);
            out.push(']');
        }
    }
}

pub(crate) fn encode(value: &Value, indent: bool) -> String {
    let mut out = String::new();
    write_value(&mut out, value, indent, 0);
    out
}

pub(crate) fn text_list(content: &str) -> UiResult<Vec<String>> {
    let Value::List(list) = decode(content)? else {
        return err("a JSON array of names is required");
    };
    let mut result = Vec::with_capacity(list.len());
    for item in list {
        let Value::Str(text) = item else {
            return err("a JSON array of names is required");
        };
        result.push(text);
    }
    Ok(result)
}

/// Reads an array of nodes, or the nodes of a ParseUINodes result.
pub(crate) fn node_list(content: &str) -> UiResult<Vec<Object>> {
    let mut value = decode(content)?;
    if let Value::Object(result) = &value {
        value = result.get("nodes").cloned().unwrap_or(Value::Null);
    }
    let Value::List(list) = value else {
        return err("a JSON array of nodes is required");
    };
    let mut nodes = Vec::with_capacity(list.len());
    for item in list {
        let Value::Object(node) = item else {
            return err("a node must be a JSON object");
        };
        nodes.push(node);
    }
    Ok(nodes)
}
