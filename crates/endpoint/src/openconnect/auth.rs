//! AnyConnect aggregate XML authentication
//! (draft-mavrogiannopoulos-openconnect; sing-openconnect
//! anyconnect_auth.go / anyconnect_form.go semantics,
//! reimplemented). Deviations: SSO v2 browser auth,
//! client-cert-request and host-scan/CSD demands error
//! explicitly naming the demand instead of being ignored;
//! legacy HTML form auth (xml_post_disabled) is a start
/// error in option parsing.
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
        .filter(|field| field.input_type != "hidden" && field.input_type != "sso")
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
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| {
                        if options.auth_group.is_empty() {
                            field.selected.clone().unwrap_or_default()
                        } else {
                            options.auth_group.clone()
                        }
                    }),
                _ => auth_values.get(&field.name).cloned().unwrap_or_default(),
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
                        value: option.value.clone(),
                        label: option.label.clone(),
                    })
                    .collect(),
                ..Default::default()
            }
        })
        .collect();
    VpnAuthChallenge {
        banner: xml_message(xml, "banner"),
        message: xml_message(xml, "message"),
        error: xml_message(xml, "error"),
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

/// `<tag param1=".." param2="..">text %s %s</tag>` rendering
/// (sing-openconnect renderAnyConnectMessage).
pub(super) fn xml_message(xml: &str, tag: &str) -> String {
    let Some(text) = xml_text(xml, tag) else {
        return String::new();
    };
    let open = format!("<{tag}");
    let params: Vec<String> = xml
        .find(&open)
        .and_then(|start| {
            let end = xml[start..].find('>')? + start;
            let tag_text = &xml[start..end];
            Some(vec![
                xml_attr(tag_text, "param1").unwrap_or_default(),
                xml_attr(tag_text, "param2").unwrap_or_default(),
            ])
        })
        .unwrap_or_default();
    let mut rendered = text;
    for param in params {
        if let Some(at) = rendered.find("%s") {
            rendered.replace_range(at..at + 2, &param);
        } else {
            break;
        }
    }
    rendered
}

/// The `id` attribute of the `<auth ...>` node
/// ("main" / "challenge" / "success" / "failure" / ...).
pub(super) fn auth_id(xml: &str) -> String {
    let mut rest = xml;
    while let Some(at) = rest.find("<auth") {
        let after = &rest[at + "<auth".len()..];
        // Skip <authentication-complete> and friends.
        if after.starts_with(|c: char| c.is_whitespace() || c == '>') {
            if let Some(end) = after.find('>') {
                return xml_attr(&after[..end], "id").unwrap_or_default();
            }
        }
        rest = after;
    }
    String::new()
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
    // A primary password was already submitted: an ocserv
    // successor main/password form asking for an OTP is then
    // answered with the token code, not the password again.
    let mut primary_password_submitted = false;
    for _round in 0..10 {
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
                // Redirect (group selection / aggregate auth
                // unsupported hint): retry the same XML body
                // at the target. Cross-host targets keep only
                // the path, as before.
                path = resolve_path(&path, location);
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
        let id = auth_id(&xml);
        // Completion: config-auth type="complete", auth
        // id="success", or a session-token (sing-openconnect
        // AuthenticationComplete / SessionToken).
        if xml.contains("type=\"complete\"") || id == "success" {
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
        if id == "failure" || xml.contains("id=\"failure\"") {
            let message = xml_message(&xml, "message");
            let message = if message.is_empty() {
                xml_message(&xml, "error")
            } else {
                message
            };
            return Err(msg(format!(
                "openconnect: {}",
                if message.is_empty() {
                    "authentication failed".to_string()
                } else {
                    message
                }
            )));
        }
        // Named explicit errors for gateway demands this
        // client does not implement, instead of submitting a
        // form the gateway will reject opaquely.
        if xml.contains("<sso-v2-login") || xml.contains("type=\"sso\"") {
            return Err(msg(
                "openconnect: AnyConnect SSO v2 browser authentication unimplemented",
            ));
        }
        if xml.contains("<client-cert-request") || xml.contains("<multiple-client-cert-request") {
            return Err(msg(
                "openconnect: gateway requested a TLS client certificate (client-cert-request) unimplemented in aggregate auth; configure tls.client_certificate for the TLS handshake",
            ));
        }
        if xml.contains("<host-scan") || xml.contains("<csd") {
            return Err(msg(
                "openconnect: gateway requires host-scan/CSD (csd.wrapper_path execution unimplemented)",
            ));
        }
        if !xml.contains("auth-request") && !xml.contains("<form") {
            // <authentication-complete/> with no form: empty
            // automatic POST (sing-openconnect
            // PostAuthenticationComplete).
            if xml.contains("<authentication-complete") {
                body = auth_reply_body(version, reported_os, &group_access, None, "");
                continue;
            }
            return Err(msg(
                "openconnect: unexpected authentication response (aggregate XML auth unsupported?)",
            ));
        }
        let opaque = extract_opaque(&xml);
        let form_action = extract_form_action(&xml).unwrap_or_else(|| path.clone());
        let fields = parse_form_fields(&xml);
        if fields.iter().any(|field| field.input_type == "sso") {
            return Err(msg(
                "openconnect: AnyConnect SSO browser authentication unimplemented",
            ));
        }
        let otp_successor = primary_password_submitted
            && id == "main"
            && is_otp_message(&xml_message(&xml, "message"));
        let (mut auth_fields, unfilled) =
            build_auth_fields(&fields, options, auth_values, &id, otp_successor)?;
        if !unfilled.is_empty() {
            // Fields the configuration cannot fill become an
            // interactive auth-pending challenge; the reply is
            // rebuilt for this same form round (opaque/form
            // action stay valid) with the submitted values.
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
            let (retry_fields, still_unfilled) =
                build_auth_fields(&fields, options, auth_values, &id, otp_successor)?;
            if !still_unfilled.is_empty() {
                return Err(msg(format!(
                    "openconnect: authentication fields not answered: {}",
                    still_unfilled.join(", ")
                )));
            }
            auth_fields = retry_fields;
        }
        if fields
            .iter()
            .any(|field| field.name == "password" && field.input_type == "password")
            && id != "challenge"
            && !otp_successor
        {
            primary_password_submitted = true;
        }
        body = auth_reply_body(
            version,
            reported_os,
            &group_access,
            opaque.as_deref(),
            &auth_fields,
        );
        path = resolve_path(&path, &form_action);
    }
    Err(msg("openconnect: authentication did not complete"))
}

fn auth_reply_body(
    version: &str,
    reported_os: &str,
    group_access: &str,
    opaque: Option<&str>,
    auth_fields: &str,
) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\">\n<version who=\"vpn\">{}</version>\n<device-id>{}</device-id>\n<group-access>{}</group-access>\n{}<auth>\n{}</auth>\n</config-auth>\n",
        xml_escape(version),
        xml_escape(reported_os),
        xml_escape(group_access),
        opaque
            .map(|opaque| format!("{opaque}\n"))
            .unwrap_or_default(),
        auth_fields
    )
}

/// ocserv OTP successor prompt spellings
/// (sing-openconnect anyConnectOcservOATHMessage).
pub(super) fn is_otp_message(message: &str) -> bool {
    let normalized = message.to_ascii_lowercase().replace('-', " ");
    normalized.contains("otp password")
        || normalized.contains("one time password")
        || normalized.contains("one time passcode")
}

/// Fill one auth-request form. Returns the `<auth>` inner XML
/// and the names of fields nothing could fill (interactive
/// challenge candidates). Hidden fields echo the server
/// value; select fields honour value/selected; the token
/// answers secondary_password / otp-like fields and the
/// challenge-round (or ocserv OTP successor) password.
pub(super) fn build_auth_fields(
    fields: &[FormField],
    options: &OpenConnectOptions,
    auth_values: &std::collections::HashMap<String, String>,
    auth_id: &str,
    otp_successor: bool,
) -> Result<(String, Vec<String>), CoreError> {
    let mut out = String::new();
    let mut unfilled = Vec::new();
    let form_entry = |name: &str| {
        options
            .form_entries
            .iter()
            .find(|entry| entry.name == name || entry.submission_key == name)
            .map(|entry| entry.value.clone())
    };
    for field in fields {
        let name = field.name.as_str();
        // Interactive answers and configured form_entries win
        // over every automatic source.
        let explicit = auth_values
            .get(name)
            .cloned()
            .filter(|value| !value.is_empty())
            .or_else(|| form_entry(name));
        let element = if name == "group_list" {
            "group-select".to_string()
        } else {
            name.to_string()
        };
        let value: Option<String> = if field.input_type == "hidden" {
            Some(explicit.unwrap_or_else(|| field.value.clone()))
        } else if name == "group_list" || field.input_type == "select" {
            let chosen = explicit
                .or_else(|| {
                    if name == "group_list" && !options.auth_group.is_empty() {
                        Some(options.auth_group.clone())
                    } else {
                        None
                    }
                })
                .or_else(|| field.selected.clone())
                .or_else(|| {
                    if field.options.len() == 1 {
                        Some(field.options[0].value.clone())
                    } else {
                        None
                    }
                });
            match chosen {
                Some(chosen) => {
                    // Match by value or label, submit the value.
                    match field
                        .options
                        .iter()
                        .find(|option| option.value == chosen || option.label == chosen)
                    {
                        Some(option) => Some(option.value.clone()),
                        None if field.options.is_empty() => Some(chosen),
                        None => {
                            return Err(msg(format!(
                                "openconnect: {} {} not offered (available: {})",
                                if name == "group_list" {
                                    "auth_group"
                                } else {
                                    name
                                },
                                chosen,
                                field
                                    .options
                                    .iter()
                                    .map(|option| option.value.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )))
                        }
                    }
                }
                None => None,
            }
        } else if name == "username" {
            explicit
                .or_else(|| {
                    if options.username.is_empty() {
                        None
                    } else {
                        Some(options.username.clone())
                    }
                })
                .or_else(|| {
                    if field.value.is_empty() {
                        None
                    } else {
                        Some(field.value.clone())
                    }
                })
        } else if name == "password" {
            if let Some(value) = explicit {
                Some(value)
            } else if (auth_id == "challenge" || otp_successor) && has_form_token(options) {
                Some(openconnect_token_code(options)?)
            } else if options.password.is_empty() {
                None
            } else {
                Some(options.password.clone())
            }
        } else if matches!(
            name,
            "secondary_password" | "second_password" | "otp" | "token" | "totp" | "hotp"
        ) && has_form_token(options)
        {
            match explicit {
                Some(value) => Some(value),
                None => Some(openconnect_token_code(options)?),
            }
        } else {
            explicit.or_else(|| {
                if field.value.is_empty() {
                    None
                } else {
                    Some(field.value.clone())
                }
            })
        };
        match value {
            Some(value) => {
                out += &format!("<{element}>{}</{element}>\n", xml_escape(&value));
            }
            None => {
                unfilled.push(name.to_string());
                out += &format!("<{element}></{element}>\n");
            }
        }
    }
    Ok((out, unfilled))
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

/// The whole `<opaque ...>...</opaque>` element, attributes
/// included, echoed verbatim in the auth-reply
/// (sing-openconnect anyConnectOpaque).
pub(super) fn extract_opaque(xml: &str) -> Option<String> {
    let start = xml.find("<opaque")?;
    let end = xml[start..].find("</opaque>")? + start + "</opaque>".len();
    Some(xml[start..end].to_string())
}

pub(super) fn extract_form_action(xml: &str) -> Option<String> {
    let start = xml.find("<form")?;
    let end = xml[start..].find('>')? + start;
    xml_attr(&xml[start..end], "action")
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct FormChoice {
    pub(super) value: String,
    pub(super) label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct FormField {
    pub(super) name: String,
    /// input type attribute (text/password/hidden/sso);
    /// select fields report "select".
    pub(super) input_type: String,
    /// Server-provided value attribute (hidden echo,
    /// text prefill).
    pub(super) value: String,
    pub(super) options: Vec<FormChoice>,
    /// Value of the option marked selected, if any.
    pub(super) selected: Option<String>,
}

fn xml_boolean(value: &str) -> bool {
    value == "1"
        || value.eq_ignore_ascii_case("true")
        || value.eq_ignore_ascii_case("yes")
        || value.eq_ignore_ascii_case("on")
}

/// Parse auth-request form fields. Inputs without a type or
/// name, submit/reset buttons and unrecognised vendor types
/// are ignored (sing-openconnect parseAnyConnectInput);
/// select options take their value attribute over the label
/// text and record the selected option.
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
        if let Some(name) = xml_attr(tag, "name").filter(|name| !name.is_empty()) {
            if is_select {
                let close = rest[tag_end..]
                    .find("</select>")
                    .map(|index| tag_end + index)
                    .unwrap_or(rest.len());
                let mut options = Vec::new();
                let mut selected = None;
                let mut inner = &rest[tag_end..close];
                while let Some(option_at) = inner.find("<option") {
                    let after = &inner[option_at..];
                    let Some(gt) = after.find('>') else { break };
                    let option_tag = &after[..gt];
                    let body = &after[gt + 1..];
                    let Some(end) = body.find("</option>") else {
                        break;
                    };
                    let label = xml_unescape(body[..end].trim());
                    let value = xml_attr(option_tag, "value")
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| label.clone());
                    if !value.is_empty() {
                        if xml_attr(option_tag, "selected").is_some_and(|value| xml_boolean(&value))
                        {
                            selected = Some(value.clone());
                        }
                        options.push(FormChoice { value, label });
                    }
                    inner = &body[end..];
                }
                if !options.is_empty() {
                    fields.push(FormField {
                        name,
                        input_type: "select".to_string(),
                        value: String::new(),
                        options,
                        selected,
                    });
                }
            } else {
                let input_type = xml_attr(tag, "type")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(input_type.as_str(), "text" | "password" | "hidden" | "sso") {
                    fields.push(FormField {
                        name,
                        input_type,
                        value: xml_attr(tag, "value").unwrap_or_default(),
                        options: Vec::new(),
                        selected: None,
                    });
                }
            }
        }
        rest = &rest[tag_end + 1..];
    }
    fields
}

#[cfg(test)]
mod aggregate_tests {
    use super::*;

    fn options() -> OpenConnectOptions {
        OpenConnectOptions {
            username: "alice".into(),
            password: "secret".into(),
            ..Default::default()
        }
    }

    #[test]
    fn hidden_select_and_prefill_fill() {
        let xml = r#"<config-auth type="auth-request"><auth id="main"><form action="/+webvpn+/index.html">
            <input type="hidden" name="tgroup" value="Employees"/>
            <input type="text" name="username" value="prefilled"/>
            <input type="password" name="password"/>
            <input type="submit" name="login" value="Login"/>
            <input type="checkbox" name="remember"/>
            <select name="group_list"><option value="emp">Employees</option><option value="con" selected="true">Contractors</option></select>
            </form></auth></config-auth>"#;
        let fields = parse_form_fields(xml);
        assert_eq!(fields.len(), 4, "{fields:?}");
        let (filled, unfilled) =
            build_auth_fields(&fields, &options(), &Default::default(), "main", false).unwrap();
        assert!(unfilled.is_empty(), "{unfilled:?}");
        assert!(filled.contains("<tgroup>Employees</tgroup>"), "{filled}");
        assert!(filled.contains("<username>alice</username>"), "{filled}");
        // Selected option's value, not its label.
        assert!(
            filled.contains("<group-select>con</group-select>"),
            "{filled}"
        );
        // auth_group matching by label submits the value.
        let mut opts = options();
        opts.auth_group = "Employees".into();
        let (filled, _) =
            build_auth_fields(&fields, &opts, &Default::default(), "main", false).unwrap();
        assert!(
            filled.contains("<group-select>emp</group-select>"),
            "{filled}"
        );
        // Unknown group errors naming the offered values.
        opts.auth_group = "Nope".into();
        assert!(build_auth_fields(&fields, &opts, &Default::default(), "main", false).is_err());
    }

    #[test]
    fn secondary_password_and_challenge_use_token() {
        let mut opts = options();
        opts.token_mode = "hotp".into();
        opts.token_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into();
        opts.server = "https://aggregate-token.example.com".into();
        let xml = r#"<form><input type="text" name="username"/><input type="password" name="password"/><input type="password" name="secondary_password"/></form>"#;
        let fields = parse_form_fields(xml);
        let (filled, unfilled) =
            build_auth_fields(&fields, &opts, &Default::default(), "main", false).unwrap();
        assert!(unfilled.is_empty());
        // RFC 4226 counter 0, and the primary password stays.
        assert!(
            filled.contains("<secondary_password>755224</secondary_password>"),
            "{filled}"
        );
        assert!(filled.contains("<password>secret</password>"), "{filled}");
        // Challenge round: password field itself is the token
        // (counter 1), not the configured password again.
        let xml = r#"<form><input type="password" name="password"/></form>"#;
        let fields = parse_form_fields(xml);
        let (filled, _) =
            build_auth_fields(&fields, &opts, &Default::default(), "challenge", false).unwrap();
        assert!(filled.contains("<password>287082</password>"), "{filled}");
    }

    #[test]
    fn opaque_and_message_and_auth_id() {
        let xml = r#"<config-auth type="auth-request"><opaque is-for="sg"><tunnel-group>Employees</tunnel-group></opaque><auth id="challenge"><message param1="alice">Enter code for %s</message></auth></config-auth>"#;
        assert_eq!(
            extract_opaque(xml).as_deref(),
            Some(r#"<opaque is-for="sg"><tunnel-group>Employees</tunnel-group></opaque>"#)
        );
        assert_eq!(xml_message(xml, "message"), "Enter code for alice");
        assert_eq!(auth_id(xml), "challenge");
        assert_eq!(auth_id("<auth><authentication-complete/></auth>"), "");
        assert!(is_otp_message("Please enter your one-time password"));
        assert!(!is_otp_message("Login failed"));
    }
}
