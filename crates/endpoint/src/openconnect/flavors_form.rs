//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

// ---- HTML form authentication (F5 / NC) ----

#[derive(Debug, Clone, Default)]
pub(super) struct HtmlField {
    pub(super) name: String,
    pub(super) kind: String,
    pub(super) value: String,
    pub(super) checked: bool,
    /// (value, text, selected) for <select>.
    pub(super) options: Vec<(String, String, bool)>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct HtmlForm {
    pub(super) action: String,
    pub(super) method: String,
    pub(super) name: String,
    pub(super) fields: Vec<HtmlField>,
}

pub(super) fn html_attr(tag: &str, attr: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    for quote in ['"', '\''] {
        let needle = format!("{attr}={quote}");
        if let Some(start) = lower.find(&needle) {
            let rest = &tag[start + needle.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(xml_unescape(&rest[..end]));
            }
        }
    }
    // Unquoted attribute value.
    let needle = format!("{attr}=");
    if let Some(start) = lower.find(&needle) {
        let rest = &tag[start + needle.len()..];
        let value: String = rest
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '>')
            .collect();
        if !value.is_empty() {
            return Some(xml_unescape(&value));
        }
    }
    None
}

pub(super) fn parse_html_forms(html: &str) -> Vec<HtmlForm> {
    let lower = html.to_ascii_lowercase();
    let mut forms = Vec::new();
    let mut offset = 0;
    while let Some(start) = lower[offset..].find("<form") {
        let start = offset + start;
        let Some(gt) = html[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + gt];
        let body_start = start + gt + 1;
        let body_end = lower[body_start..]
            .find("</form>")
            .map(|at| body_start + at)
            .unwrap_or(html.len());
        let body = &html[body_start..body_end];
        let body_lower = &lower[body_start..body_end];
        let mut form = HtmlForm {
            action: html_attr(tag, "action").unwrap_or_default(),
            method: html_attr(tag, "method")
                .unwrap_or_else(|| "get".into())
                .to_ascii_lowercase(),
            name: html_attr(tag, "name")
                .or_else(|| html_attr(tag, "id"))
                .unwrap_or_default(),
            fields: Vec::new(),
        };
        // Inputs.
        let mut at = 0;
        while let Some(found) = body_lower[at..].find("<input") {
            let found = at + found;
            let Some(gt) = body[found..].find('>') else {
                break;
            };
            let tag = &body[found..found + gt];
            if let Some(name) = html_attr(tag, "name") {
                form.fields.push(HtmlField {
                    name,
                    kind: html_attr(tag, "type")
                        .unwrap_or_else(|| "text".into())
                        .to_ascii_lowercase(),
                    value: html_attr(tag, "value").unwrap_or_default(),
                    checked: tag.to_ascii_lowercase().contains("checked"),
                    options: Vec::new(),
                });
            }
            at = found + gt + 1;
        }
        // Selects with options.
        let mut at = 0;
        while let Some(found) = body_lower[at..].find("<select") {
            let found = at + found;
            let Some(gt) = body[found..].find('>') else {
                break;
            };
            let tag = &body[found..found + gt];
            let inner_start = found + gt + 1;
            let inner_end = body_lower[inner_start..]
                .find("</select>")
                .map(|end| inner_start + end)
                .unwrap_or(body.len());
            let inner = &body[inner_start..inner_end];
            let inner_lower = &body_lower[inner_start..inner_end];
            let mut options = Vec::new();
            let mut oat = 0;
            while let Some(ofound) = inner_lower[oat..].find("<option") {
                let ofound = oat + ofound;
                let Some(ogt) = inner[ofound..].find('>') else {
                    break;
                };
                let otag = &inner[ofound..ofound + ogt];
                let text_start = ofound + ogt + 1;
                let text_end = inner_lower[text_start..]
                    .find("</option>")
                    .map(|end| text_start + end)
                    .unwrap_or(inner.len());
                let text = xml_unescape(inner[text_start..text_end].trim());
                let value = html_attr(otag, "value").unwrap_or_else(|| text.clone());
                options.push((value, text, otag.to_ascii_lowercase().contains("selected")));
                oat = text_end;
            }
            if let Some(name) = html_attr(tag, "name") {
                form.fields.push(HtmlField {
                    name,
                    kind: "select".into(),
                    value: String::new(),
                    checked: false,
                    options,
                });
            }
            at = inner_end;
        }
        forms.push(form);
        offset = body_end;
    }
    forms
}

pub(super) fn resolve_location(
    current_path: &str,
    location: &str,
    host: &str,
) -> Result<String, CoreError> {
    if let Some(rest) = location
        .strip_prefix("https://")
        .or_else(|| location.strip_prefix("http://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        let authority_host = authority.rsplit(':').next_back().unwrap_or(authority);
        let _ = authority_host;
        if authority != host && !authority.starts_with(&format!("{host}:")) {
            return Err(msg(format!(
                "openconnect: cross-host auth redirect to {authority} unimplemented"
            )));
        }
        return Ok(path.to_string());
    }
    if location.starts_with('/') {
        return Ok(location.to_string());
    }
    let base = current_path
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("");
    Ok(format!("{base}/{location}"))
}

pub(super) fn auth_cookie_present(state: &AuthState, flavor: &str) -> bool {
    let has = |name: &str| {
        state
            .cookies
            .iter()
            .any(|(n, v)| n == name && !v.is_empty())
    };
    match flavor {
        "f5" => has("MRHSession") && has("F5_ST"),
        "nc" => has("DSID"),
        _ => false,
    }
}

pub(super) fn cookie_state_from_config(cookie: &str) -> AuthState {
    let mut state = AuthState {
        cookies: Vec::new(),
    };
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            state
                .cookies
                .push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    state
}

/// Fill one HTML form from the configuration. Returns
/// (name, value) pairs to submit.
pub(super) fn fill_html_form(
    form: &HtmlForm,
    options: &OpenConnectOptions,
) -> Result<Vec<(String, String)>, CoreError> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut password_seen = false;
    let has_username_field = form.fields.iter().any(|f| {
        let name = f.name.to_ascii_lowercase();
        name.contains("user") || name.contains("login")
    });
    for field in &form.fields {
        let name_lower = field.name.to_ascii_lowercase();
        // Configured form entries win by submission key/name.
        if let Some(entry) = options
            .form_entries
            .iter()
            .find(|e| e.submission_key == field.name || e.name == field.name)
        {
            out.push((field.name.clone(), entry.value.clone()));
            continue;
        }
        match field.kind.as_str() {
            "hidden" => out.push((field.name.clone(), field.value.clone())),
            "checkbox" | "radio" => {
                if field.checked {
                    out.push((field.name.clone(), field.value.clone()));
                }
            }
            "submit" | "button" | "image" => {
                if !out.iter().any(|(n, _)| n == &field.name) {
                    out.push((field.name.clone(), field.value.clone()));
                }
            }
            "select" => {
                let chosen = field
                    .options
                    .iter()
                    .find(|(value, text, _)| {
                        !options.auth_group.is_empty()
                            && (value == &options.auth_group || text == &options.auth_group)
                    })
                    .or_else(|| field.options.iter().find(|(_, _, selected)| *selected))
                    .or_else(|| field.options.first());
                if let Some((value, _, _)) = chosen {
                    out.push((field.name.clone(), value.clone()));
                }
            }
            "password" => {
                if !password_seen
                    && !name_lower.contains("token")
                    && !name_lower.contains("otp")
                    && !name_lower.contains("passcode")
                {
                    password_seen = true;
                    out.push((field.name.clone(), options.password.clone()));
                } else {
                    // Second password / token prompt.
                    let code = if !options.token_mode.is_empty() {
                        openconnect_token_code(options)?
                    } else {
                        options.password.clone()
                    };
                    out.push((field.name.clone(), code));
                }
            }
            _ => {
                if name_lower.contains("user")
                    || name_lower.contains("login")
                    || name_lower.contains("email")
                {
                    out.push((field.name.clone(), options.username.clone()));
                } else if name_lower.contains("realm")
                    || name_lower.contains("domain")
                    || name_lower.contains("group")
                {
                    out.push((
                        field.name.clone(),
                        if options.auth_group.is_empty() {
                            field.value.clone()
                        } else {
                            options.auth_group.clone()
                        },
                    ));
                } else if name_lower.contains("token")
                    || name_lower.contains("otp")
                    || name_lower.contains("passcode")
                    || name_lower.contains("code")
                {
                    let code = if !options.token_mode.is_empty() {
                        openconnect_token_code(options)?
                    } else if !has_username_field {
                        options.password.clone()
                    } else {
                        String::new()
                    };
                    out.push((field.name.clone(), code));
                } else {
                    out.push((field.name.clone(), field.value.clone()));
                }
            }
        }
    }
    Ok(out)
}

/// HTML form authentication loop for F5/NC: GET the start
/// page, fill and submit forms, follow same-host redirects,
/// until the flavor session cookie appears.
pub(super) async fn html_authenticate(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
    user_agent: &str,
    flavor: &str,
) -> Result<AuthState, CoreError> {
    let mut state = cookie_state_from_config(&options.cookie);
    if auth_cookie_present(&state, flavor) {
        return Ok(state);
    }
    if flavor == "nc" && !options.cookie.is_empty() && !options.cookie.contains('=') {
        state
            .cookies
            .push(("DSID".to_string(), options.cookie.clone()));
        return Ok(state);
    }
    let mut http = connect_tls(engine, url, tag, options, false).await?;
    let mut path = if url.path.is_empty() {
        "/".to_string()
    } else {
        url.path.clone()
    };
    let mut last_form_signature = String::new();
    let mut repeats = 0;
    for _round in 0..16 {
        let cookie_header = state.cookie_header();
        let response = http_get(&mut http, url, user_agent, &path, Some(&cookie_header)).await?;
        state.absorb(&response);
        if auth_cookie_present(&state, flavor) {
            return Ok(state);
        }
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = response.header("location") {
                path = resolve_location(&path, location, &url.host)?;
                continue;
            }
        }
        let body = String::from_utf8_lossy(&response.body).into_owned();
        if body.contains("SAMLResponse") || body.contains("saml") && body.contains("RelayState") {
            return Err(msg(format!(
                "openconnect {flavor}: SAML/SSO authentication unimplemented"
            )));
        }
        let forms = parse_html_forms(&body);
        let Some(form) = forms
            .iter()
            .find(|form| {
                form.fields.iter().any(|f| f.kind == "password")
                    || form
                        .fields
                        .iter()
                        .any(|f| f.name.to_ascii_lowercase().contains("user"))
            })
            .or_else(|| forms.first())
        else {
            return Err(msg(format!(
                "openconnect {flavor}: no login form at {path} (HTTP {}); JSON/SAML form variants unimplemented",
                response.status
            )));
        };
        let signature = format!("{}|{}|{}", form.name, form.action, path);
        if signature == last_form_signature {
            repeats += 1;
            if repeats >= 2 {
                return Err(msg(format!(
                    "openconnect {flavor}: authentication failed (login form '{}' returned repeatedly; wrong credentials or unsupported challenge)",
                    form.name
                )));
            }
        } else {
            repeats = 0;
            last_form_signature = signature;
        }
        let fields = fill_html_form(form, options)?;
        let action = if form.action.is_empty() {
            path.clone()
        } else {
            resolve_location(&path, &form.action, &url.host)?
        };
        let encoded = fields
            .iter()
            .map(|(name, value)| format!("{}={}", form_encode(name), form_encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        let cookie_header = state.cookie_header();
        let response = if form.method == "post" {
            http_form(
                &mut http,
                url,
                user_agent,
                &action,
                &encoded,
                Some(&cookie_header),
            )
            .await?
        } else {
            let separator = if action.contains('?') { '&' } else { '?' };
            http_get(
                &mut http,
                url,
                user_agent,
                &format!("{action}{separator}{encoded}"),
                Some(&cookie_header),
            )
            .await?
        };
        state.absorb(&response);
        if auth_cookie_present(&state, flavor) {
            return Ok(state);
        }
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = response.header("location") {
                path = resolve_location(&action, location, &url.host)?;
                continue;
            }
        }
        // Some gateways answer the POST with the next form
        // directly; loop by re-GETting the action only when
        // the body has no form, otherwise process inline by
        // pointing path at the action and reusing the body
        // through a synthetic redirect is complex -- the
        // gateways re-serve the form on GET, so do that.
        path = action;
    }
    Err(msg(format!(
        "openconnect {flavor}: authentication did not complete after 16 rounds"
    )))
}
