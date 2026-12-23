//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

pub(super) struct AuthState {
    pub(super) cookies: Vec<(String, String)>,
}

impl AuthState {
    pub(super) fn absorb(&mut self, response: &HttpResponse) {
        for cookie in response.headers_all("set-cookie") {
            {
                let pair = cookie.split_once(';').map(|(p, _)| p).unwrap_or(cookie);
                if let Some((name, value)) = pair.split_once('=') {
                    let name = name.trim().to_string();
                    self.cookies.retain(|(n, _)| *n != name);
                    self.cookies.push((name, value.trim().to_string()));
                }
            }
        }
    }
    pub(super) fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
    pub(super) fn webvpn(&self) -> Option<String> {
        self.cookies
            .iter()
            .find(|(name, _)| name == "webvpn")
            .map(|(_, value)| value.clone())
    }
}

pub(super) fn extract_webvpn_cookie(cookie: &str) -> Option<String> {
    if cookie.is_empty() {
        return None;
    }
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("webvpn=") {
            return Some(value.to_string());
        }
    }
    // Bare value form (sing-box documentation).
    if !cookie.contains('=') {
        return Some(cookie.to_string());
    }
    None
}

/// Credentials challenge for flavors without a server form
/// (gp/fortinet) and as the generic username/password form.
pub(super) fn credentials_challenge(username: &str, error: &str) -> VpnAuthChallenge {
    VpnAuthChallenge {
        error: error.to_string(),
        username: username.to_string(),
        form: Some(VpnAuthForm {
            fields: vec![
                VpnAuthFormField {
                    submission_key: "username".into(),
                    name: "username".into(),
                    kind: FIELD_KIND_TEXT.into(),
                    value: username.to_string(),
                    ..Default::default()
                },
                VpnAuthFormField {
                    submission_key: "password".into(),
                    name: "password".into(),
                    kind: FIELD_KIND_PASSWORD.into(),
                    ..Default::default()
                },
            ],
        }),
        ..Default::default()
    }
}

/// Interactive challenge from a gateway auth-request form:
/// banner/message/error carried over, every form field
/// presented (username/group prefilled, secrets never).
pub(super) fn form_challenge(
    xml: &str,
    fields: &[FormField],
    options: &OpenConnectOptions,
    auth_values: &std::collections::HashMap<String, String>,
) -> VpnAuthChallenge {
    let form_fields = fields
        .iter()
        .map(|field| {
            let kind = if field.input_type == "select" {
                FIELD_KIND_SELECT
            } else if field.input_type == "password" || field.name == "password" {
                FIELD_KIND_PASSWORD
            } else {
                FIELD_KIND_TEXT
            };
            let value = match field.name.as_str() {
                "username" => auth_values
                    .get("username")
                    .cloned()
                    .unwrap_or_else(|| options.username.clone()),
                "group_list" => auth_values
                    .get("group_list")
                    .cloned()
                    .unwrap_or_else(|| options.auth_group.clone()),
                _ => String::new(),
            };
            VpnAuthFormField {
                submission_key: field.name.clone(),
                name: field.name.clone(),
                kind: kind.to_string(),
                value,
                options: field
                    .options
                    .iter()
                    .map(|option| VpnAuthFormChoice {
                        value: option.clone(),
                        label: option.clone(),
                    })
                    .collect(),
                ..Default::default()
            }
        })
        .collect();
    VpnAuthChallenge {
        banner: xml_text(xml, "banner").unwrap_or_default(),
        message: xml_text(xml, "message").unwrap_or_default(),
        error: xml_text(xml, "error").unwrap_or_default(),
        username: auth_values
            .get("username")
            .cloned()
            .unwrap_or_else(|| options.username.clone()),
        form: Some(VpnAuthForm {
            fields: form_fields,
        }),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn authenticate(
    http: &mut HttpConn,
    url: &ServerUrl,
    options: &OpenConnectOptions,
    user_agent: &str,
    version: &str,
    reported_os: &str,
    broker: &Arc<AuthChallengeBroker>,
    auth_values: &mut std::collections::HashMap<String, String>,
) -> Result<String, CoreError> {
    let mut state = AuthState {
        cookies: Vec::new(),
    };
    let group_access = format!("https://{}{}", url.host, url.path);
    let init_body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"init\">\n<version who=\"vpn\">{}</version>\n<device-id>{}</device-id>\n<group-access>{}</group-access>\n</config-auth>\n",
        xml_escape(version),
        xml_escape(reported_os),
        xml_escape(&group_access)
    );
    let mut path = url.path.clone();
    let mut body = init_body;
    for round in 0..10 {
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nX-Transcend-Version: 1\r\nX-Aggregate-Auth: 1\r\nX-AnyConnect-Platform: {reported_os}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            url.host,
            body.len()
        );
        if !state.cookies.is_empty() {
            request += &format!("Cookie: {}\r\n", state.cookie_header());
        }
        request += "\r\n";
        request += &body;
        let response = http.request(&request, true).await?;
        state.absorb(&response);
        if (300..400).contains(&response.status) {
            if let Some(location) = response.header("location") {
                path = resolve_path(&path, location);
                if round == 0 {
                    // Aggregate auth unsupported hint; keep
                    // trying XML at the redirect target once.
                    continue;
                }
                continue;
            }
        }
        if response.status != 200 {
            return Err(msg(format!(
                "openconnect: authentication HTTP status {}",
                response.status
            )));
        }
        let xml = String::from_utf8_lossy(&response.body).into_owned();
        if xml.contains("type=\"complete\"") {
            if let Some(cookie) = state.webvpn() {
                return Ok(cookie);
            }
            if let Some(token) = xml_text(&xml, "session-token") {
                if !token.is_empty() {
                    return Ok(token);
                }
            }
            return Err(msg(
                "openconnect: authentication complete but no webvpn cookie",
            ));
        }
        if xml.contains("id=\"failure\"") {
            let message = xml_text(&xml, "message")
                .or_else(|| xml_text(&xml, "error"))
                .unwrap_or_else(|| "authentication failed".into());
            return Err(msg(format!("openconnect: {message}")));
        }
        if !xml.contains("auth-request") {
            return Err(msg(
                "openconnect: unexpected authentication response (aggregate XML auth unsupported?)",
            ));
        }
        // Build auth-reply from the form definition. Fields
        // the configuration cannot fill (missing credentials,
        // unselected auth group, unknown required fields)
        // become an interactive auth-pending challenge
        // (protocol/openconnect/status.go): the form is
        // published and this attempt waits for the daemon
        // api response, then fills from the submitted values.
        let opaque = extract_opaque(&xml);
        let form_action = extract_form_action(&xml).unwrap_or_else(|| path.clone());
        let fields = parse_form_fields(&xml);
        let mut auth_fields = String::new();
        let mut unfilled: Vec<String> = Vec::new();
        for field in &fields {
            match field.name.as_str() {
                "username" => {
                    let value = auth_values
                        .get("username")
                        .cloned()
                        .unwrap_or_else(|| options.username.clone());
                    if value.is_empty() {
                        unfilled.push(field.name.clone());
                    }
                    auth_fields += &format!("<username>{}</username>\n", xml_escape(&value));
                }
                "password" => {
                    let value = auth_values
                        .get("password")
                        .cloned()
                        .unwrap_or_else(|| options.password.clone());
                    if value.is_empty() {
                        unfilled.push(field.name.clone());
                    }
                    auth_fields += &format!("<password>{}</password>\n", xml_escape(&value));
                }
                "group_list" => {
                    let group = auth_values
                        .get("group_list")
                        .cloned()
                        .unwrap_or_else(|| options.auth_group.clone());
                    if group.is_empty() {
                        if field.options.len() > 1 {
                            unfilled.push(field.name.clone());
                        }
                    } else {
                        if !field.options.is_empty() && !field.options.iter().any(|o| o == &group) {
                            return Err(msg(format!(
                                "openconnect: auth_group {} not offered (available: {})",
                                group,
                                field.options.join(", ")
                            )));
                        }
                        auth_fields +=
                            &format!("<group-select>{}</group-select>\n", xml_escape(&group));
                    }
                }
                other => {
                    // form_entries (option/openconnect.go) fill
                    // arbitrary auth fields by name/submission_key;
                    // token totp/hotp fills otp-like fields;
                    // interactive answers fill the rest.
                    if let Some(value) = auth_values.get(other) {
                        auth_fields += &format!("<{other}>{}</{other}>\n", xml_escape(value));
                    } else if let Some(entry) = options
                        .form_entries
                        .iter()
                        .find(|entry| entry.name == other || entry.submission_key == other)
                    {
                        auth_fields +=
                            &format!("<{other}>{}</{other}>\n", xml_escape(&entry.value));
                    } else if matches!(
                        other,
                        "otp" | "token" | "totp" | "hotp" | "second_password" | "answer"
                    ) && !options.token_mode.is_empty()
                    {
                        match openconnect_token_code(options) {
                            Ok(code) => {
                                auth_fields += &format!("<{other}>{code}</{other}>\n");
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        unfilled.push(other.to_string());
                    }
                }
            }
        }
        if !unfilled.is_empty() {
            let challenge = form_challenge(&xml, &fields, options, auth_values);
            let response = broker.request(challenge).await?;
            let Some(values) = response.form else {
                return Err(msg(
                    "openconnect: browser authentication response to a form challenge",
                ));
            };
            for (key, value) in values {
                auth_values.insert(key, value);
            }
            // Rebuild the auth-reply for this same form round
            // with the submitted values (opaque/form action
            // stay valid for this round).
            let mut retry_fields = String::new();
            let mut still_unfilled = Vec::new();
            for field in &fields {
                let value = auth_values.get(&field.name).cloned().unwrap_or_default();
                match field.name.as_str() {
                    "username" => {
                        if value.is_empty() && options.username.is_empty() {
                            still_unfilled.push(field.name.clone());
                        }
                        let value = if value.is_empty() {
                            options.username.clone()
                        } else {
                            value
                        };
                        retry_fields += &format!("<username>{}</username>\n", xml_escape(&value));
                    }
                    "password" => {
                        if value.is_empty() && options.password.is_empty() {
                            still_unfilled.push(field.name.clone());
                        }
                        let value = if value.is_empty() {
                            options.password.clone()
                        } else {
                            value
                        };
                        retry_fields += &format!("<password>{}</password>\n", xml_escape(&value));
                    }
                    "group_list" => {
                        if !value.is_empty() {
                            retry_fields +=
                                &format!("<group-select>{}</group-select>\n", xml_escape(&value));
                        }
                    }
                    other => {
                        if value.is_empty() {
                            still_unfilled.push(other.to_string());
                        } else {
                            retry_fields += &format!("<{other}>{}</{other}>\n", xml_escape(&value));
                        }
                    }
                }
            }
            if !still_unfilled.is_empty() {
                return Err(msg(format!(
                    "openconnect: authentication fields not answered: {}",
                    still_unfilled.join(", ")
                )));
            }
            auth_fields = retry_fields;
        }
        body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\">\n<version who=\"vpn\">{}</version>\n<device-id>{}</device-id>\n<group-access>{}</group-access>\n{}<auth>\n{}</auth>\n</config-auth>\n",
            xml_escape(version),
            xml_escape(reported_os),
            xml_escape(&group_access),
            opaque
                .map(|opaque| format!("<opaque>{opaque}</opaque>\n"))
                .unwrap_or_default(),
            auth_fields
        );
        path = resolve_path(&path, &form_action);
    }
    Err(msg("openconnect: authentication did not complete"))
}

pub(super) fn resolve_path(current: &str, location: &str) -> String {
    if let Some(rest) = location.strip_prefix("https://") {
        return match rest.find('/') {
            Some(index) => rest[index..].to_string(),
            None => "/".to_string(),
        };
    }
    if location.starts_with('/') {
        return location.to_string();
    }
    let base = current.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    format!("{base}/{location}")
}

pub(super) fn extract_opaque(xml: &str) -> Option<String> {
    let start = xml.find("<opaque")?;
    let gt = xml[start..].find('>')? + start;
    let end = xml[gt..].find("</opaque>")? + gt;
    Some(xml[gt + 1..end].to_string())
}

pub(super) fn extract_form_action(xml: &str) -> Option<String> {
    let start = xml.find("<form")?;
    let end = xml[start..].find('>')? + start;
    xml_attr(&xml[start..end], "action")
}

pub(super) struct FormField {
    pub(super) name: String,
    /// input type attribute (text/password/...); select
    /// fields report "select".
    pub(super) input_type: String,
    pub(super) options: Vec<String>,
}

pub(super) fn parse_form_fields(xml: &str) -> Vec<FormField> {
    let mut fields = Vec::new();
    let mut rest = xml;
    loop {
        let input_at = rest.find("<input");
        let select_at = rest.find("<select");
        let (at, is_select) = match (input_at, select_at) {
            (Some(a), Some(b)) => {
                if a < b {
                    (a, false)
                } else {
                    (b, true)
                }
            }
            (Some(a), None) => (a, false),
            (None, Some(b)) => (b, true),
            (None, None) => break,
        };
        let tag_end = match rest[at..].find('>') {
            Some(end) => at + end,
            None => break,
        };
        let tag = &rest[at..tag_end];
        if let Some(name) = xml_attr(tag, "name") {
            let mut options = Vec::new();
            if is_select {
                let close = rest[tag_end..]
                    .find("</select>")
                    .map(|index| tag_end + index)
                    .unwrap_or(rest.len());
                let mut inner = &rest[tag_end..close];
                while let Some(option_at) = inner.find("<option") {
                    let after = &inner[option_at..];
                    if let Some(gt) = after.find('>') {
                        let body = &after[gt + 1..];
                        if let Some(end) = body.find("</option>") {
                            options.push(xml_unescape(body[..end].trim()));
                            inner = &body[end..];
                            continue;
                        }
                    }
                    break;
                }
            }
            let input_type = if is_select {
                "select".to_string()
            } else {
                xml_attr(tag, "type").unwrap_or_else(|| "text".to_string())
            };
            fields.push(FormField {
                name,
                input_type,
                options,
            });
        }
        rest = &rest[tag_end + 1..];
    }
    fields
}
