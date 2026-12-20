// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= match / rewrite execution =================

pub(crate) struct MatchMessage<'a> {
    pub(crate) url: &'a str,
    pub(crate) method: &'a str,
    pub(crate) request_headers: &'a [(String, String)],
    pub(crate) status: Option<u16>,
    pub(crate) response_headers: Option<&'a [(String, String)]>,
}

impl CompiledMatch {
    pub(crate) fn matches(&self, message: &MatchMessage) -> bool {
        if !self.children.is_empty() || self.subject.is_empty() {
            if self.any {
                return self.children.iter().any(|c| c.matches(message));
            }
            return self.children.iter().all(|c| c.matches(message));
        }
        let value: Option<String> = match self.subject.as_str() {
            "url" => Some(message.url.to_string()),
            "request.method" => Some(message.method.to_string()),
            "request.header" => message
                .request_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(&self.header))
                .map(|(_, v)| v.clone()),
            "response.status" => message.status.map(|s| s.to_string()),
            "response.header" => message.response_headers.and_then(|headers| {
                headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&self.header))
                    .map(|(_, v)| v.clone())
            }),
            _ => None,
        };
        let Some(value) = value else {
            return false;
        };
        if let Some(equals) = &self.equals {
            return &value == equals;
        }
        if let Some(regex) = &self.regex {
            return regex.is_match(&value);
        }
        false
    }
}

pub(crate) fn rule_matches<T>(rule: &CompiledRule<T>, message: &MatchMessage) -> bool {
    rule.pattern.is_match(message.url)
        && rule
            .match_
            .as_ref()
            .is_none_or(|condition| condition.matches(message))
}

pub(crate) fn exceeds_limit(len: usize, limit: i64) -> bool {
    limit > 0 && len as i64 > limit
}

pub(crate) fn decode_body(message: &mut HttpMessage) {
    // content_encoding.go: gzip/deflate/br/zstd bodies are decoded
    // for processing and re-emitted uncompressed with framing
    // fixed. Unknown encodings or decode failures keep
    // the original body and header untouched.
    let encodings: Vec<String> = message
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, v)| {
            v.split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .filter(|e| !e.is_empty() && e != "identity")
        .collect();
    if encodings.is_empty() {
        return;
    }
    if let Ok(body) = decode_content_bytes(&message.body, &encodings, DECODE_LIMIT) {
        message.body = body;
        message.set_header("Content-Encoding", Vec::new());
    }
}

pub struct ExchangeOutcome {
    pub response: HttpMessage,
}

impl Processing {
    pub(crate) fn rewrite_headers(
        &self,
        phase: &str,
        message: &mut HttpMessage,
        request: &HttpMessage,
        note: &mut dyn FnMut(&str),
    ) {
        let Some(rewrite) = &self.rewrite else {
            return;
        };
        for (rule, regex) in &rewrite.headers {
            if rule.options.phase != phase {
                continue;
            }
            let match_message = MatchMessage {
                url: &request.url,
                method: &request.method,
                request_headers: &request.headers,
                status: if phase == "response" {
                    Some(message.status)
                } else {
                    None
                },
                response_headers: if phase == "response" {
                    Some(&message.headers)
                } else {
                    None
                },
            };
            if !rule_matches(rule, &match_message) {
                continue;
            }
            let key = canonical_header(&rule.options.header);
            let is_host = phase == "request" && key == "Host";
            let mut values: Vec<String> = message
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(&key))
                .map(|(_, v)| v.clone())
                .collect();
            match rule.options.operation.as_str() {
                "add" => values.push(rule.options.value.clone()),
                "delete" => values.clear(),
                "replace" => {
                    if !values.is_empty() {
                        values = vec![rule.options.value.clone()];
                    }
                }
                "replace_regex" => {
                    if let Some(regex) = regex {
                        values = values
                            .iter()
                            .map(|value| {
                                regex
                                    .replace_all(value, rule.options.replacement.as_str())
                                    .into_owned()
                            })
                            .collect();
                    }
                }
                _ => {}
            }
            if is_host {
                if let Some(host) = values.first() {
                    if let Ok(mut parsed) = parse_url(&message.url) {
                        let (host_name, port) = split_authority(host, parsed.port);
                        parsed.host = host_name;
                        parsed.port = port;
                        message.url = format!(
                            "{}://{}{}",
                            parsed.scheme,
                            authority_of(&parsed),
                            parsed.path_query
                        );
                    }
                }
            }
            message.set_header(&key, values);
            note(&rule.label);
        }
    }

    pub(crate) fn rewrite_body(
        &self,
        phase: &str,
        request: &HttpMessage,
        response: Option<&HttpMessage>,
        body: &mut Vec<u8>,
        note: &mut dyn FnMut(&str),
    ) {
        let Some(rewrite) = &self.rewrite else {
            return;
        };
        let limit = if phase == "request" {
            rewrite.request_limit
        } else {
            rewrite.response_limit
        };
        if exceeds_limit(body.len(), limit) {
            note("Body rewrite skipped: body exceeded max body bytes; original body preserved");
            return;
        }
        for (rule, body_rule) in &rewrite.bodies {
            if rule.options.phase != phase {
                continue;
            }
            let match_message = MatchMessage {
                url: &request.url,
                method: &request.method,
                request_headers: &request.headers,
                status: response.map(|r| r.status),
                response_headers: response.map(|r| r.headers.as_slice()),
            };
            if !rule_matches(rule, &match_message) {
                continue;
            }
            match body_rule {
                BodyRule::Regex(regex) => {
                    let Ok(text) = std::str::from_utf8(body) else {
                        continue;
                    };
                    let replaced = regex.replace_all(text, rule.options.replacement.as_str());
                    *body = replaced.into_owned().into_bytes();
                    note(&rule.label);
                }
                BodyRule::Jq(jq) => match run_jq(jq, body, limit) {
                    Ok(Some(next)) => {
                        *body = next;
                        note(&rule.label);
                    }
                    Ok(None) => note(&rule.label),
                    // rewrite_json.go: a failing jq rule is
                    // skipped with a warning, body preserved.
                    Err(e) => note(&format!("{}: jq skipped: {e}", rule.label)),
                },
            }
        }
    }

    pub(crate) fn scripts_for(
        &self,
        phase: &str,
        request: &HttpMessage,
    ) -> Vec<&CompiledRule<HttpScript>> {
        let Some(scripts) = &self.scripts else {
            return Vec::new();
        };
        scripts
            .http
            .iter()
            .filter(|rule| {
                rule.options.phase == phase
                    && rule_matches(
                        rule,
                        &MatchMessage {
                            url: &request.url,
                            method: &request.method,
                            request_headers: &request.headers,
                            status: None,
                            response_headers: None,
                        },
                    )
            })
            .collect()
    }

    pub(crate) fn has_body_rules(&self, phase: &str, request: &HttpMessage) -> bool {
        self.rewrite.as_ref().is_some_and(|rewrite| {
            rewrite.bodies.iter().any(|(rule, _)| {
                rule.options.phase == phase
                    && rule_matches(
                        rule,
                        &MatchMessage {
                            url: &request.url,
                            method: &request.method,
                            request_headers: &request.headers,
                            status: None,
                            response_headers: None,
                        },
                    )
            })
        })
    }
}

pub(crate) fn local_response(
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> HttpMessage {
    HttpMessage {
        method: String::new(),
        url: String::new(),
        status,
        headers,
        body,
    }
}
