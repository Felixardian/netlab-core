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

/// Absolute https URL for a gateway path/location (browser
/// challenge URLs must be absolute; the gateway is always
/// TLS here).
pub(super) fn gateway_absolute_url(url: &ServerUrl, location: &str) -> String {
    if location.starts_with("https://") || location.starts_with("http://") {
        return location.to_string();
    }
    let authority = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let authority = if url.port == 443 {
        authority
    } else {
        format!("{authority}:{}", url.port)
    };
    if location.starts_with('/') {
        format!("https://{authority}{location}")
    } else {
        format!("https://{authority}/{location}")
    }
}

fn location_host(location: &str) -> Option<String> {
    let rest = location
        .strip_prefix("https://")
        .or_else(|| location.strip_prefix("http://"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(stripped) = authority.strip_prefix('[') {
        return stripped.split(']').next().map(str::to_string);
    }
    Some(
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
            .to_string(),
    )
}

/// F5 APM SAML/SSO redirect detection: a redirect whose
/// target mentions SAML (the APM SAML SP endpoints live
/// under /saml/..., IdP URLs carry SAMLRequest) or that
/// leaves the gateway host entirely (external IdP) cannot
/// be followed by the form client and becomes a browser
/// challenge instead. Returns the absolute browser URL.
pub(super) fn f5_saml_redirect(url: &ServerUrl, location: &str) -> Option<String> {
    let lower = location.to_ascii_lowercase();
    let cross_host =
        location_host(location).is_some_and(|host| !host.eq_ignore_ascii_case(&url.host));
    if lower.contains("saml") || cross_host {
        Some(gateway_absolute_url(url, location))
    } else {
        None
    }
}

/// F5 APM SAML auto-submit form detection: a form carrying
/// SAMLRequest/SAMLResponse, posting to a SAML endpoint, or
/// posting cross-host (to the IdP) is a browser flow, not a
/// credential form.
pub(super) fn f5_saml_form(url: &ServerUrl, forms: &[HtmlForm]) -> bool {
    forms.iter().any(|form| {
        form.fields.iter().any(|field| {
            field.name.eq_ignore_ascii_case("SAMLRequest")
                || field.name.eq_ignore_ascii_case("SAMLResponse")
        }) || form.action.to_ascii_lowercase().contains("saml")
            || location_host(&form.action).is_some_and(|host| !host.eq_ignore_ascii_case(&url.host))
    })
}

/// Browser (cookie-mode) challenge for F5 SAML/SSO,
/// following the official browser-challenge shape
/// (adapter/vpn.go VPNBrowserRequest/VPNBrowserCookies;
/// sing-openconnect has GP/Fortinet browser SAML but no F5
/// path, so the cookie set is the F5 APM session model):
/// the browser starts at `browser_url`, completes the IdP
/// flow, lands back on the APM webtop (/my.policy), and
/// returns the MRHSession + F5_ST session cookies.
pub(super) fn f5_saml_challenge(url: &ServerUrl, browser_url: String) -> VpnAuthChallenge {
    VpnAuthChallenge {
        message: "F5 SAML/SSO authentication requires a browser".into(),
        browser: Some(VpnBrowserRequest {
            url: browser_url,
            cookie_final_url: gateway_absolute_url(url, "/my.policy"),
            cookie_names: vec!["MRHSession".into(), "F5_ST".into()],
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Validate and absorb a browser result for F5 SAML: only
/// the requested session cookies, no duplicates, both
/// present and non-empty, and a final URL (when reported)
/// on the gateway host. Anything else is an explicit
/// invalid-browser-authentication error, never a silent
/// fallthrough to password auth.
pub(super) fn apply_f5_browser_result(
    state: &mut AuthState,
    url: &ServerUrl,
    result: &adapter::VpnBrowserResult,
) -> Result<(), CoreError> {
    if !result.final_url.is_empty() {
        match location_host(&result.final_url) {
            Some(host) if host.eq_ignore_ascii_case(&url.host) => {}
            _ => {
                return Err(msg(format!(
                    "openconnect f5: invalid browser authentication result: final URL is not on the gateway host: {}",
                    result.final_url
                )))
            }
        }
    }
    let mut seen: Vec<&str> = Vec::new();
    for (name, value) in &result.cookies {
        if name != "MRHSession" && name != "F5_ST" {
            return Err(msg(format!(
                "openconnect f5: invalid browser authentication result: unrequested cookie: {name}"
            )));
        }
        if seen.contains(&name.as_str()) {
            return Err(msg(format!(
                "openconnect f5: invalid browser authentication result: duplicate cookie: {name}"
            )));
        }
        if value.is_empty() {
            return Err(msg(format!(
                "openconnect f5: invalid browser authentication result: empty cookie: {name}"
            )));
        }
        seen.push(name.as_str());
    }
    for required in ["MRHSession", "F5_ST"] {
        if !seen.contains(&required) {
            return Err(msg(format!(
                "openconnect f5: invalid browser authentication result: missing {required} cookie"
            )));
        }
    }
    for (name, value) in &result.cookies {
        state.cookies.retain(|(n, _)| n != name);
        state.cookies.push((name.clone(), value.clone()));
    }
    Ok(())
}

/// Run one F5 SAML browser challenge through the broker
/// and absorb the returned session cookies.
async fn f5_saml_authenticate(
    broker: &Arc<AuthChallengeBroker>,
    url: &ServerUrl,
    state: &mut AuthState,
    browser_url: String,
) -> Result<(), CoreError> {
    let response = broker.request(f5_saml_challenge(url, browser_url)).await?;
    let Some(result) = response.browser else {
        return Err(msg(
            "openconnect f5: form authentication response to a browser (SAML) challenge",
        ));
    };
    apply_f5_browser_result(state, url, &result)
}

/// HTML form authentication loop for F5/NC: GET the start
/// page, fill and submit forms, follow same-host redirects,
/// until the flavor session cookie appears. F5 SAML/SSO
/// (redirect or auto-submit form to an IdP) becomes a
/// browser challenge on `broker`; a password form with no
/// configured credentials becomes a credentials challenge
/// (only when it actually appears, so SAML-only gateways
/// never prompt for a password).
pub(super) async fn html_authenticate(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
    user_agent: &str,
    flavor: &str,
    broker: &Arc<AuthChallengeBroker>,
) -> Result<AuthState, CoreError> {
    let mut options = options.clone();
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
    let mut http = connect_tls(engine, url, tag, &options, false).await?;
    let mut path = if url.path.is_empty() {
        "/".to_string()
    } else {
        url.path.clone()
    };
    let mut last_form_signature = String::new();
    let mut repeats = 0;
    let mut credentials_asked = false;
    for _round in 0..16 {
        let cookie_header = state.cookie_header();
        let response = http_get(&mut http, url, user_agent, &path, Some(&cookie_header)).await?;
        state.absorb(&response);
        if auth_cookie_present(&state, flavor) {
            return Ok(state);
        }
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = response.header("location") {
                let location = location.to_string();
                if flavor == "f5" {
                    if let Some(browser_url) = f5_saml_redirect(url, &location) {
                        if options.external_auth_disabled {
                            return Err(msg(
                                "openconnect f5: gateway requested disabled external authentication (external_auth_disabled)",
                            ));
                        }
                        f5_saml_authenticate(broker, url, &mut state, browser_url).await?;
                        if auth_cookie_present(&state, flavor) {
                            return Ok(state);
                        }
                        path = "/my.policy".to_string();
                        continue;
                    }
                }
                path = resolve_location(&path, &location, &url.host)?;
                continue;
            }
        }
        let body = String::from_utf8_lossy(&response.body).into_owned();
        let forms = parse_html_forms(&body);
        if flavor == "f5" && f5_saml_form(url, &forms) {
            if options.external_auth_disabled {
                return Err(msg(
                    "openconnect f5: gateway requested disabled external authentication (external_auth_disabled)",
                ));
            }
            // The browser replays this page: the auto-submit
            // form posts SAMLRequest to the IdP and the flow
            // returns to the APM ACS, setting the session
            // cookies.
            let browser_url = gateway_absolute_url(url, &path);
            f5_saml_authenticate(broker, url, &mut state, browser_url).await?;
            if auth_cookie_present(&state, flavor) {
                return Ok(state);
            }
            path = "/my.policy".to_string();
            continue;
        }
        if body.contains("SAMLResponse") || body.contains("saml") && body.contains("RelayState") {
            return Err(msg(format!(
                "openconnect {flavor}: SAML/SSO authentication unimplemented"
            )));
        }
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
        // A password form is actually on offer: honor
        // password_authentication_disabled, and challenge
        // interactively when no credentials are configured
        // instead of submitting empty ones.
        if form.fields.iter().any(|f| f.kind == "password") {
            if options.password_authentication_disabled {
                return Err(msg(format!(
                    "openconnect {flavor}: gateway offered password authentication but password_authentication_disabled is set (SAML/cookie only)"
                )));
            }
            if (options.username.is_empty() || options.password.is_empty()) && !credentials_asked {
                credentials_asked = true;
                let response = broker
                    .request(credentials_challenge(&options.username, ""))
                    .await?;
                let Some(values) = response.form else {
                    return Err(msg(
                        "openconnect: browser authentication response to a form challenge",
                    ));
                };
                if let Some(username) = values.get("username") {
                    if !username.is_empty() {
                        options.username = username.clone();
                    }
                }
                if let Some(password) = values.get("password") {
                    options.password = password.clone();
                }
            }
        }
        let fields = fill_html_form(form, &options)?;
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
                let location = location.to_string();
                if flavor == "f5" {
                    if let Some(browser_url) = f5_saml_redirect(url, &location) {
                        if options.external_auth_disabled {
                            return Err(msg(
                                "openconnect f5: gateway requested disabled external authentication (external_auth_disabled)",
                            ));
                        }
                        f5_saml_authenticate(broker, url, &mut state, browser_url).await?;
                        if auth_cookie_present(&state, flavor) {
                            return Ok(state);
                        }
                        path = "/my.policy".to_string();
                        continue;
                    }
                }
                path = resolve_location(&action, &location, &url.host)?;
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

#[cfg(test)]
mod f5_saml_tests {
    use super::*;

    fn gateway() -> ServerUrl {
        ServerUrl {
            host: "vpn.example.com".into(),
            port: 443,
            path: "/".into(),
        }
    }

    #[test]
    fn saml_redirect_detection() {
        let url = gateway();
        // Same-host SAML SP endpoint.
        assert_eq!(
            f5_saml_redirect(&url, "/saml/sp/profile/redirectorpost/sso").as_deref(),
            Some("https://vpn.example.com/saml/sp/profile/redirectorpost/sso")
        );
        // Cross-host IdP redirect.
        assert_eq!(
            f5_saml_redirect(
                &url,
                "https://idp.example.net/sso?SAMLRequest=abc&RelayState=x"
            )
            .as_deref(),
            Some("https://idp.example.net/sso?SAMLRequest=abc&RelayState=x")
        );
        // Ordinary same-host redirects stay in the form loop.
        assert_eq!(f5_saml_redirect(&url, "/my.policy"), None);
        assert_eq!(
            f5_saml_redirect(&url, "https://vpn.example.com/my.policy"),
            None
        );
        // Non-default port is carried into absolute URLs.
        let url = ServerUrl {
            port: 8443,
            ..gateway()
        };
        assert_eq!(
            gateway_absolute_url(&url, "/my.policy"),
            "https://vpn.example.com:8443/my.policy"
        );
    }

    #[test]
    fn saml_form_detection() {
        let url = gateway();
        let saml = parse_html_forms(
            r#"<form method="post" action="https://idp.example.net/sso">
                 <input type="hidden" name="SAMLRequest" value="abc">
                 <input type="hidden" name="RelayState" value="x">
               </form>"#,
        );
        assert!(f5_saml_form(&url, &saml));
        let login = parse_html_forms(
            r#"<form method="post" action="/my.policy">
                 <input type="text" name="username">
                 <input type="password" name="password">
               </form>"#,
        );
        assert!(!f5_saml_form(&url, &login));
    }

    #[test]
    fn browser_result_validation() {
        let url = gateway();
        let good = adapter::VpnBrowserResult {
            final_url: "https://vpn.example.com/my.policy".into(),
            cookies: vec![
                ("MRHSession".into(), "sess".into()),
                ("F5_ST".into(), "1z1z1z".into()),
            ],
            headers: Vec::new(),
        };
        let mut state = AuthState {
            cookies: Vec::new(),
        };
        apply_f5_browser_result(&mut state, &url, &good).unwrap();
        assert!(auth_cookie_present(&state, "f5"));

        for (result, want) in [
            (
                adapter::VpnBrowserResult {
                    cookies: vec![("MRHSession".into(), "sess".into())],
                    ..Default::default()
                },
                "missing F5_ST",
            ),
            (
                adapter::VpnBrowserResult {
                    cookies: vec![
                        ("MRHSession".into(), "a".into()),
                        ("MRHSession".into(), "b".into()),
                        ("F5_ST".into(), "c".into()),
                    ],
                    ..Default::default()
                },
                "duplicate cookie",
            ),
            (
                adapter::VpnBrowserResult {
                    cookies: vec![
                        ("MRHSession".into(), "a".into()),
                        ("F5_ST".into(), "c".into()),
                        ("Other".into(), "x".into()),
                    ],
                    ..Default::default()
                },
                "unrequested cookie",
            ),
            (
                adapter::VpnBrowserResult {
                    final_url: "https://evil.example.net/my.policy".into(),
                    cookies: vec![
                        ("MRHSession".into(), "a".into()),
                        ("F5_ST".into(), "c".into()),
                    ],
                    headers: Vec::new(),
                },
                "not on the gateway host",
            ),
        ] {
            let mut state = AuthState {
                cookies: Vec::new(),
            };
            let err = apply_f5_browser_result(&mut state, &url, &result)
                .unwrap_err()
                .to_string();
            assert!(err.contains(want), "want {want} in {err}");
            assert!(!auth_cookie_present(&state, "f5"));
        }
    }

    #[test]
    fn challenge_shape() {
        let challenge = f5_saml_challenge(&gateway(), "https://idp.example.net/sso".into());
        let browser = challenge.browser.unwrap();
        assert_eq!(browser.url, "https://idp.example.net/sso");
        assert_eq!(
            browser.cookie_final_url,
            "https://vpn.example.com/my.policy"
        );
        assert_eq!(browser.cookie_names, ["MRHSession", "F5_ST"]);
        assert!(challenge.form.is_none());
    }

    struct StubEngine;

    impl DialContext for StubEngine {
        fn resolve_domain<'a>(
            &'a self,
            host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
            let host = host.to_string();
            Box::pin(async move {
                host.parse::<IpAddr>()
                    .map(|ip| vec![ip])
                    .map_err(|_| msg("stub resolve"))
            })
        }
        fn dial<'a>(
            &'a self,
            target: &'a Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            let address = format!("{}:{}", target.host, target.port);
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect(&address).await?;
                Ok(Box::pin(stream) as BoxStream)
            })
        }
        fn route(&self, _target: &Target) -> Result<adapter::RouteDecision, CoreError> {
            Err(msg("stub route"))
        }
        fn resolve_group_network(
            &self,
            _tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Err(msg("stub group"))
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a common::UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
            Box::pin(async { Err(msg("stub packet leaf")) })
        }
        #[allow(clippy::too_many_arguments)]
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (IpAddr, u16),
            dst: &'a common::UdpAddr,
            payload: &'a [u8],
            _timeout: Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            let dst = dst.clone();
            let payload = payload.to_vec();
            Box::pin(async move {
                reply.deliver(&dst, &payload).await;
                Ok(())
            })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("stub dns")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("stub hijack")) })
        }
    }

    /// Mock F5 gateway (TLS, self-signed): replies with the
    /// scripted responses in order on one keep-alive
    /// connection and records every request head+body.
    #[allow(deprecated)]
    async fn spawn_f5_gateway(responses: Vec<String>) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let mut buffer: Vec<u8> = Vec::new();
            for response in responses {
                let head_end = loop {
                    if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break index;
                    }
                    let mut chunk = [0u8; 8192];
                    let n = tls.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "gateway: client closed early");
                    buffer.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                let content_length: usize = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse().ok())
                    })
                    .unwrap_or(0);
                while buffer.len() < head_end + 4 + content_length {
                    let mut chunk = [0u8; 8192];
                    let n = tls.read(&mut chunk).await.unwrap();
                    buffer.extend_from_slice(&chunk[..n]);
                }
                let body =
                    String::from_utf8_lossy(&buffer[head_end + 4..head_end + 4 + content_length])
                        .into_owned();
                buffer.drain(..head_end + 4 + content_length);
                recorded.lock().unwrap().push(format!("{head}\n{body}"));
                tls.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (port, requests)
    }

    fn f5_options(port: u16) -> OpenConnectOptions {
        OpenConnectOptions {
            server: format!("https://127.0.0.1:{port}/"),
            flavor: "f5".into(),
            tls_insecure: true,
            ..Default::default()
        }
    }

    async fn wait_pending(broker: &Arc<AuthChallengeBroker>) -> adapter::VpnAuthChallenge {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(challenge) = broker.pending() {
                    return challenge;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("auth challenge published")
    }

    #[tokio::test]
    async fn saml_redirect_browser_flow_mock() {
        // Gateway redirects to the IdP; no username/password
        // is configured and none is asked for: the browser
        // challenge carries the IdP URL and the session
        // cookies come back through the broker.
        let (port, _requests) = spawn_f5_gateway(vec![
            "HTTP/1.1 302 Found\r\nLocation: https://idp.example.net/sso?SAMLRequest=abc&RelayState=x\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
        ])
        .await;
        let options = f5_options(port);
        let url = parse_server(&options.server).unwrap();
        let broker = AuthChallengeBroker::new();
        let engine: Arc<dyn DialContext> = Arc::new(StubEngine);
        let task = {
            let broker = broker.clone();
            tokio::spawn(async move {
                html_authenticate(&engine, &url, "oc", &options, "ua", "f5", &broker).await
            })
        };
        let challenge = wait_pending(&broker).await;
        let browser = challenge.browser.clone().expect("browser challenge");
        assert_eq!(
            browser.url,
            "https://idp.example.net/sso?SAMLRequest=abc&RelayState=x"
        );
        assert_eq!(browser.cookie_names, ["MRHSession", "F5_ST"]);
        assert!(challenge.form.is_none());
        broker
            .complete(
                &challenge.id,
                adapter::VpnAuthResponse {
                    form: None,
                    browser: Some(adapter::VpnBrowserResult {
                        final_url: format!("https://127.0.0.1:{port}/my.policy"),
                        cookies: vec![
                            ("MRHSession".into(), "sess".into()),
                            ("F5_ST".into(), "1z1z".into()),
                        ],
                        headers: Vec::new(),
                    }),
                },
            )
            .unwrap();
        let state = task.await.unwrap().unwrap();
        assert!(auth_cookie_present(&state, "f5"));
        assert!(state.cookie_header().contains("MRHSession=sess"));
    }

    #[tokio::test]
    async fn saml_external_auth_disabled_mock() {
        let (port, _requests) = spawn_f5_gateway(vec![
            "HTTP/1.1 302 Found\r\nLocation: /saml/sp/profile/redirectorpost/sso\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
        ])
        .await;
        let mut options = f5_options(port);
        options.external_auth_disabled = true;
        let url = parse_server(&options.server).unwrap();
        let broker = AuthChallengeBroker::new();
        let engine: Arc<dyn DialContext> = Arc::new(StubEngine);
        let err = match html_authenticate(&engine, &url, "oc", &options, "ua", "f5", &broker).await
        {
            Ok(_) => panic!("external_auth_disabled must reject SAML"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("disabled external authentication"), "{err}");
        assert!(!broker.has_pending());
    }

    #[tokio::test]
    async fn password_form_challenges_only_when_offered_mock() {
        // Password gateway + no configured credentials: the
        // credentials challenge appears after probing, and
        // the submitted values are posted to the form.
        let form = r#"<html><form method="post" action="/my.policy" name="logon">
            <input type="text" name="username">
            <input type="password" name="password">
            <input type="submit" name="vhost" value="standard">
            </form></html>"#;
        let (port, requests) = spawn_f5_gateway(vec![
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{form}",
                form.len()
            ),
            "HTTP/1.1 302 Found\r\nLocation: /my.policy\r\nSet-Cookie: MRHSession=sess; path=/\r\nSet-Cookie: F5_ST=1z1z; path=/\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
        ])
        .await;
        let options = f5_options(port);
        let url = parse_server(&options.server).unwrap();
        let broker = AuthChallengeBroker::new();
        let engine: Arc<dyn DialContext> = Arc::new(StubEngine);
        let task = {
            let broker = broker.clone();
            tokio::spawn(async move {
                html_authenticate(&engine, &url, "oc", &options, "ua", "f5", &broker).await
            })
        };
        let challenge = wait_pending(&broker).await;
        assert!(challenge.form.is_some(), "credentials form challenge");
        assert!(challenge.browser.is_none());
        let mut values = std::collections::HashMap::new();
        values.insert("username".to_string(), "alice".to_string());
        values.insert("password".to_string(), "secret".to_string());
        broker
            .complete(&challenge.id, adapter::VpnAuthResponse::form(values))
            .unwrap();
        let state = task.await.unwrap().unwrap();
        assert!(auth_cookie_present(&state, "f5"));
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].contains("username=alice"), "{}", requests[1]);
        assert!(requests[1].contains("password=secret"), "{}", requests[1]);
    }
}
