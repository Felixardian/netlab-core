// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl UsageTracker {
    /// AggregatedUsage.Load: missing file is fine, a corrupt
    /// file disables tracking (caller logs and drops it).
    pub(crate) fn load(
        kind: &str,
        path: &str,
        logger: Option<Arc<common::Logger>>,
        log_tag: String,
    ) -> Result<Arc<Self>, String> {
        let mut state = UsageState {
            last_updated_unix: None,
            combinations: Vec::new(),
        };
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let value: serde_json::Value =
                    serde_json::from_str(&text).map_err(|e| e.to_string())?;
                state.last_updated_unix = value["last_updated"].as_str().and_then(usage_parse_time);
                if let Some(combinations) = value["combinations"].as_array() {
                    for combination in combinations {
                        let read_stats = |stats: &serde_json::Value| UsageStats {
                            request_count: stats["request_count"].as_i64().unwrap_or(0),
                            messages_count: stats["messages_count"].as_i64().unwrap_or(0),
                            // ocm UsageStats.UnmarshalJSON legacy
                            // prompt/completion token names.
                            input_tokens: stats["input_tokens"]
                                .as_i64()
                                .filter(|v| *v != 0)
                                .unwrap_or_else(|| stats["prompt_tokens"].as_i64().unwrap_or(0)),
                            output_tokens: stats["output_tokens"]
                                .as_i64()
                                .filter(|v| *v != 0)
                                .unwrap_or_else(|| {
                                    stats["completion_tokens"].as_i64().unwrap_or(0)
                                }),
                            cached_tokens: stats["cached_tokens"].as_i64().unwrap_or(0),
                            cache_read_input_tokens: stats["cache_read_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                            cache_creation_input_tokens: stats["cache_creation_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                            cache_creation_5m_input_tokens: stats["cache_creation_5m_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                            cache_creation_1h_input_tokens: stats["cache_creation_1h_input_tokens"]
                                .as_i64()
                                .unwrap_or(0),
                        };
                        let mut by_user = std::collections::BTreeMap::new();
                        if let Some(users) = combination["by_user"].as_object() {
                            for (user, stats) in users {
                                by_user.insert(user.clone(), read_stats(stats));
                            }
                        }
                        let mut context_window =
                            combination["context_window"].as_i64().unwrap_or(0);
                        let service_tier = if kind == "ocm" {
                            // normalizeCombinations (ocm).
                            if context_window <= 0 {
                                context_window = 272_000;
                            }
                            ocm_normalize_service_tier(
                                combination["service_tier"].as_str().unwrap_or_default(),
                            )
                            .to_string()
                        } else {
                            String::new()
                        };
                        state.combinations.push(UsageCombination {
                            model: combination["model"]
                                .as_str()
                                .unwrap_or_default()
                                .to_string(),
                            service_tier,
                            context_window,
                            week_start_unix: combination["week_start_unix"].as_i64().unwrap_or(0),
                            total: read_stats(&combination["total"]),
                            by_user,
                        });
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        Ok(Arc::new(Self {
            kind: kind.to_string(),
            path: path.to_string(),
            logger,
            log_tag,
            state: Mutex::new(state),
            save_state: Mutex::new((None, false)),
        }))
    }

    pub(crate) fn combination_cost(
        &self,
        combination: &UsageCombination,
        stats: &UsageStats,
    ) -> f64 {
        if self.kind == "ccm" {
            ccm_cost(stats, &combination.model, combination.context_window)
        } else {
            ocm_cost(
                stats,
                &combination.model,
                &combination.service_tier,
                combination.context_window,
            )
        }
    }

    /// AggregatedUsage.ToJSON + MarshalIndent("", "  ").
    pub(crate) fn to_json(&self, state: &UsageState) -> String {
        let stats_json = |combination: &UsageCombination, stats: &UsageStats, indent: &str| {
            let cost = self.combination_cost(combination, stats);
            let mut lines = vec![format!(
                "{indent}\"request_count\": {}",
                stats.request_count
            )];
            if self.kind == "ccm" {
                lines.push(format!(
                    "{indent}\"messages_count\": {}",
                    stats.messages_count
                ));
            }
            lines.push(format!("{indent}\"input_tokens\": {}", stats.input_tokens));
            lines.push(format!(
                "{indent}\"output_tokens\": {}",
                stats.output_tokens
            ));
            if self.kind == "ccm" {
                lines.push(format!(
                    "{indent}\"cache_read_input_tokens\": {}",
                    stats.cache_read_input_tokens
                ));
                lines.push(format!(
                    "{indent}\"cache_creation_input_tokens\": {}",
                    stats.cache_creation_input_tokens
                ));
                if stats.cache_creation_5m_input_tokens != 0 {
                    lines.push(format!(
                        "{indent}\"cache_creation_5m_input_tokens\": {}",
                        stats.cache_creation_5m_input_tokens
                    ));
                }
                if stats.cache_creation_1h_input_tokens != 0 {
                    lines.push(format!(
                        "{indent}\"cache_creation_1h_input_tokens\": {}",
                        stats.cache_creation_1h_input_tokens
                    ));
                }
            } else {
                lines.push(format!(
                    "{indent}\"cached_tokens\": {}",
                    stats.cached_tokens
                ));
            }
            lines.push(format!("{indent}\"cost_usd\": {}", usage_json_cost(cost)));
            format!(
                "{{\n{}\n{}}}",
                lines.join(",\n"),
                &indent[..indent.len() - 2]
            )
        };
        let mut total_cost = 0.0;
        let mut by_user_cost: std::collections::BTreeMap<String, f64> = Default::default();
        let mut by_week_cost: std::collections::BTreeMap<String, f64> = Default::default();
        let mut by_user_week_cost: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, f64>,
        > = Default::default();
        let mut combination_texts: Vec<String> = Vec::new();
        for combination in &state.combinations {
            let combination_cost = self.combination_cost(combination, &combination.total);
            total_cost += combination_cost;
            if combination.week_start_unix > 0 {
                let week_key = usage_week_key(combination.week_start_unix);
                *by_week_cost.entry(week_key.clone()).or_default() += combination_cost;
                for (user, stats) in &combination.by_user {
                    *by_user_week_cost
                        .entry(user.clone())
                        .or_default()
                        .entry(week_key.clone())
                        .or_default() += self.combination_cost(combination, stats);
                }
            }
            let mut lines = vec![format!(
                "      \"model\": {}",
                usage_json_string(&combination.model)
            )];
            if self.kind == "ocm" && !combination.service_tier.is_empty() {
                lines.push(format!(
                    "      \"service_tier\": {}",
                    usage_json_string(&combination.service_tier)
                ));
            }
            lines.push(format!(
                "      \"context_window\": {}",
                combination.context_window
            ));
            if combination.week_start_unix != 0 {
                lines.push(format!(
                    "      \"week_start_unix\": {}",
                    combination.week_start_unix
                ));
            }
            lines.push(format!(
                "      \"total\": {}",
                stats_json(combination, &combination.total, "        ")
            ));
            if combination.by_user.is_empty() {
                lines.push("      \"by_user\": {}".to_string());
            } else {
                let users: Vec<String> = combination
                    .by_user
                    .iter()
                    .map(|(user, stats)| {
                        *by_user_cost.entry(user.clone()).or_default() +=
                            self.combination_cost(combination, stats);
                        format!(
                            "        {}: {}",
                            usage_json_string(user),
                            stats_json(combination, stats, "          ")
                        )
                    })
                    .collect();
                lines.push(format!(
                    "      \"by_user\": {{\n{}\n      }}",
                    users.join(",\n")
                ));
            }
            combination_texts.push(format!("    {{\n{}\n    }}", lines.join(",\n")));
        }
        let cost_map_json = |map: &std::collections::BTreeMap<String, f64>, indent: &str| {
            if map.is_empty() {
                return "{}".to_string();
            }
            let entries: Vec<String> = map
                .iter()
                .map(|(key, cost)| {
                    format!(
                        "{indent}  {}: {}",
                        usage_json_string(key),
                        usage_json_cost(usage_round_cost(*cost))
                    )
                })
                .collect();
            format!("{{\n{}\n{indent}}}", entries.join(",\n"))
        };
        let mut cost_lines = vec![
            format!(
                "    \"total_usd\": {}",
                usage_json_cost(usage_round_cost(total_cost))
            ),
            format!("    \"by_user\": {}", cost_map_json(&by_user_cost, "    ")),
        ];
        if !by_week_cost.is_empty() {
            cost_lines.push(format!(
                "    \"by_week\": {}",
                cost_map_json(&by_week_cost, "    ")
            ));
        }
        if !by_user_week_cost.is_empty() {
            let users: Vec<String> = by_user_week_cost
                .iter()
                .map(|(user, weeks)| {
                    format!(
                        "      {}: {}",
                        usage_json_string(user),
                        cost_map_json(weeks, "      ")
                    )
                })
                .collect();
            cost_lines.push(format!(
                "    \"by_user_and_week\": {{\n{}\n    }}",
                users.join(",\n")
            ));
        }
        let combinations = if combination_texts.is_empty() {
            "[]".to_string()
        } else {
            format!("[\n{}\n  ]", combination_texts.join(",\n"))
        };
        format!(
            "{{\n  \"last_updated\": {},\n  \"costs\": {{\n{}\n  }},\n  \"combinations\": {}\n}}",
            usage_json_string(&usage_format_time(state.last_updated_unix)),
            cost_lines.join(",\n"),
            combinations
        )
    }

    /// AggregatedUsage.Save: tmp file + rename, 0644.
    pub(crate) fn save(&self) -> Result<(), String> {
        let text = {
            let state = self.state.lock().unwrap();
            self.to_json(&state)
        };
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let tmp = format!("{}.tmp", self.path);
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        }
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        self.save_state.lock().unwrap().0 = Some(Instant::now());
        Ok(())
    }

    /// scheduleSave: at most one save per minute.
    pub(crate) fn schedule_save(self: &Arc<Self>) {
        const SAVE_INTERVAL: Duration = Duration::from_secs(60);
        let delay = {
            let mut save_state = self.save_state.lock().unwrap();
            match save_state.0 {
                None => Some(Duration::ZERO),
                Some(last) if last.elapsed() >= SAVE_INTERVAL => Some(Duration::ZERO),
                Some(last) => {
                    if save_state.1 {
                        None
                    } else {
                        save_state.1 = true;
                        Some(SAVE_INTERVAL - last.elapsed())
                    }
                }
            }
        };
        let Some(delay) = delay else { return };
        let tracker = self.clone();
        runtime::spawn_scoped(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
                tracker.save_state.lock().unwrap().1 = false;
            }
            if let Err(e) = tracker.save() {
                if let Some(logger) = &tracker.logger {
                    logger.log_tagged(
                        LogLevel::Error,
                        &tracker.log_tag,
                        format!("save usage statistics: {e}"),
                    );
                }
            }
        });
    }

    /// AddUsageWithCycleHint (ccm field set; ocm passes
    /// messages/cache fields as 0 and cached_tokens).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_usage(
        self: &Arc<Self>,
        model: &str,
        service_tier: &str,
        context_window: i64,
        week_start_unix: i64,
        user: &str,
        delta: UsageStats,
    ) {
        if model.is_empty() || context_window <= 0 {
            return;
        }
        let service_tier = if self.kind == "ocm" {
            ocm_normalize_service_tier(service_tier).to_string()
        } else {
            String::new()
        };
        {
            let mut state = self.state.lock().unwrap();
            state.last_updated_unix = Some(unix_now() as i64);
            let index = match state.combinations.iter().position(|c| {
                c.model == model
                    && c.service_tier == service_tier
                    && c.context_window == context_window
                    && c.week_start_unix == week_start_unix
            }) {
                Some(index) => index,
                None => {
                    state.combinations.push(UsageCombination {
                        model: model.to_string(),
                        service_tier: service_tier.clone(),
                        context_window,
                        week_start_unix,
                        total: UsageStats::default(),
                        by_user: Default::default(),
                    });
                    state.combinations.len() - 1
                }
            };
            let combination = &mut state.combinations[index];
            let mut delta = delta;
            if delta.cache_creation_input_tokens == 0 {
                delta.cache_creation_input_tokens =
                    delta.cache_creation_5m_input_tokens + delta.cache_creation_1h_input_tokens;
            }
            let apply = |stats: &mut UsageStats| {
                stats.request_count += 1;
                stats.messages_count += delta.messages_count;
                stats.input_tokens += delta.input_tokens;
                stats.output_tokens += delta.output_tokens;
                stats.cached_tokens += delta.cached_tokens;
                stats.cache_read_input_tokens += delta.cache_read_input_tokens;
                stats.cache_creation_input_tokens += delta.cache_creation_input_tokens;
                stats.cache_creation_5m_input_tokens += delta.cache_creation_5m_input_tokens;
                stats.cache_creation_1h_input_tokens += delta.cache_creation_1h_input_tokens;
            };
            apply(&mut combination.total);
            if !user.is_empty() {
                apply(combination.by_user.entry(user.to_string()).or_default());
            }
        }
        self.schedule_save();
    }
}
