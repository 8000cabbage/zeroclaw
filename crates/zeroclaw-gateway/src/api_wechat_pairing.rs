//! Dashboard status and agent assignment for saved personal WeChat accounts.

use anyhow::Context;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use zeroclaw_channels::listing::is_channel_type_compiled;
use zeroclaw_channels::orchestrator::{
    active_channel_owner, enabled_agent_aliases, has_explicit_channel_bindings,
};
use zeroclaw_channels::wechat::{WeChatChannel, WeChatLoginState};
use zeroclaw_config::providers::ChannelRef;
use zeroclaw_config::schema::Config;

use crate::api::compiled_readiness_key_for_alias;
use crate::api_config::{RetainedConfigWrite, persist_and_swap_retaining};
use crate::principal_gate::{
    ConfigWriteAuthorization, ConfigWriteSet, RequestPrincipal, WriteDenied,
    authorize_config_write, require_config_operator, wechat_pairing_operator,
};
use crate::{AppState, ConfigWriteGuard};

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct PairRequest {
    alias: String,
    agent: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
struct PairTarget {
    channel: Option<zeroclaw_config::schema::WeChatConfig>,
    owner: Option<String>,
}

impl PairTarget {
    fn read(config: &Config, alias: &str) -> Self {
        Self {
            channel: config.channels.wechat.get(alias).cloned(),
            owner: channel_owner(config, alias).map(str::to_owned),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct StatusQuery {
    alias: String,
}

#[derive(Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Progress {
    Linked,
    Enabling,
    Ready,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ApplyError {
    Save,
    ConfigChanged,
    AgentUnavailable,
}

fn response(progress: Progress) -> Response {
    Json(progress).into_response()
}

fn error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

fn unauthenticated() -> Response {
    // The usual config routes can run in the unauthenticated posture. QR
    // credentials must remain behind an authenticated operator session.
    error(
        StatusCode::FORBIDDEN,
        "An authenticated Dashboard administrator is required to connect WeChat.",
    )
}

// Keep a disabled agent's claim, too. Pairing must never silently reassign it.
fn channel_owner<'a>(config: &'a Config, alias: &str) -> Option<&'a str> {
    let reference = format!("wechat.{alias}");
    config.agent_for_channel(&reference).or_else(|| {
        config.agents.iter().find_map(|(name, agent)| {
            agent
                .channels
                .iter()
                .any(|ch| ch.as_str() == reference)
                .then_some(name.as_str())
        })
    })
}

// The channel list only probes enabled, assigned aliases. An unassigned
// account can already be linked, so query the same probe before routing.
fn saved_login(config: &Config, alias: &str) -> Option<(Progress, Option<String>)> {
    let channel = config.channels.wechat.get(alias)?;
    let dir = WeChatChannel::instance_state_dir(config, alias);
    let login = WeChatChannel::login_state(&dir);
    if login == WeChatLoginState::Absent {
        return None;
    }
    let reference = format!("wechat.{alias}");
    let owner = if channel.enabled {
        active_channel_owner(config, &reference)
    } else {
        None
    };
    let progress = if login == WeChatLoginState::Expired {
        Progress::Expired
    } else if owner.is_none() {
        Progress::Linked
    } else if zeroclaw_runtime::health::snapshot()
        .components
        .get(&format!("channel:{reference}"))
        .is_some_and(crate::api::component_health_ok_and_fresh)
    {
        Progress::Ready
    } else {
        Progress::Enabling
    };
    Some((progress, owner))
}

fn saved_progress(config: &Config, alias: &str) -> Option<Progress> {
    saved_login(config, alias).map(|(progress, _)| progress)
}

// The first explicit binding ends the router's legacy fallback for *all*
// channels. Never silently move those channels to an agent or stop them.
fn legacy_channels(config: &Config, alias: &str) -> Vec<String> {
    if has_explicit_channel_bindings(config) {
        return Vec::new();
    }
    config
        .channels_by_alias()
        .into_iter()
        .filter(|ch| {
            ch.enabled
                && (ch.channel_type != "wechat" || ch.alias != alias)
                && is_channel_type_compiled(compiled_readiness_key_for_alias(config, ch))
        })
        .map(|ch| format!("{}.{}", ch.channel_type, ch.alias))
        .collect()
}

pub(crate) async fn options(
    State(state): State<AppState>,
    principal: RequestPrincipal,
    headers: HeaderMap,
    Query(query): Query<StatusQuery>,
) -> Response {
    let config = state.config.read();
    let agents = enabled_agent_aliases(&config);
    let enabled = config
        .channels
        .wechat
        .get(&query.alias)
        .is_some_and(|c| c.enabled);
    let login = saved_login(&config, &query.alias);
    let expired = matches!(login, Some((Progress::Expired, _)));
    let linked = login.is_some() && !expired;
    let online = matches!(login, Some((Progress::Ready, _)));
    // An implicit route can serve messages but is not an assignment.
    let owner = channel_owner(&config, &query.alias);
    let fallback_owner = login
        .and_then(|(_, route)| route)
        .filter(|_| owner.is_none());
    let available =
        wechat_pairing_operator(&principal, &headers).is_some() && state.reload_tx.is_some();
    let legacy = if available && !agents.is_empty() && owner.is_none() {
        legacy_channels(&config, &query.alias)
    } else {
        Vec::new()
    };
    Json(serde_json::json!({
        "available": available, "agents": agents, "owner": owner, "fallback_owner": fallback_owner,
        "legacy_channels": legacy, "linked": linked, "enabled": enabled, "online": online,
        "expired": expired
    }))
    .into_response()
}

/// Resolve the submission against current config. Use this during both
/// admission and activation, since the operator can edit config while the
/// phone is waiting for confirmation.
fn configure_pairing(config: &mut Config, request: &PairRequest) -> anyhow::Result<()> {
    zeroclaw_config::helpers::validate_alias_key(&request.alias).map_err(anyhow::Error::msg)?;
    let reference = format!("wechat.{}", request.alias);
    // A new legacy channel may have appeared during QR confirmation.
    // Keep the login pending in that case. /assign requires an enabled result.
    if let Some(name) = request
        .agent
        .as_ref()
        .filter(|_| legacy_channels(config, &request.alias).is_empty())
    {
        if config.agents.iter().any(|(alias, agent)| {
            alias != name && agent.channels.iter().any(|item| item.as_str() == reference)
        }) {
            anyhow::bail!("This WeChat channel already belongs to another agent.");
        }
        let agent = config
            .agents
            .get_mut(name)
            .filter(|agent| agent.enabled)
            .context("Select an enabled agent.")?;
        if !agent.channels.iter().any(|item| item.as_str() == reference) {
            agent.channels.push(ChannelRef::new(reference.clone()));
            config.mark_dirty(&format!("agents.{name}.channels"));
        }
    }
    // Preserve implicit CLI routing only on reconnect. A new login stays
    // inactive until assigned and a manually paused channel stays paused.
    let assigned = config.agent_for_channel(&reference).is_some()
        || (!has_explicit_channel_bindings(config)
            && matches!(saved_login(config, &request.alias), Some((_, Some(_)))));
    let channel = config
        .channels
        .wechat
        .entry(request.alias.clone())
        .or_default();
    channel.enabled = assigned && (channel.enabled || request.agent.is_some());
    config.mark_dirty(&format!("channels.wechat.{}.enabled", request.alias));
    Ok(())
}

// Confirmation can arrive long after admission. Recheck the operator's live
// grants under the same config guard that will publish the changes.
fn authorize_pairing(
    principal: &RequestPrincipal,
    before: &Config,
    working: &Config,
    commit: &ConfigWriteGuard,
) -> Result<ConfigWriteAuthorization, WriteDenied> {
    require_config_operator(principal, commit)?;
    authorize_config_write(
        principal,
        ConfigWriteSet::by_effect(
            before,
            working,
            working.dirty_paths.iter().map(String::as_str),
        ),
        commit,
    )
}

async fn begin_pairing_write(state: &AppState) -> Result<ConfigWriteGuard, &'static str> {
    if state.reload_tx.is_none() {
        return Err("Start the ZeroClaw daemon to connect WeChat.");
    }
    state
        .begin_config_commit()
        .await
        .map_err(|_| "Configuration is reloading. Try again.")
}

// A pairing can append to one agent's channel list. Keep the same lifecycle
// reservation as an agent property edit through the entire commit, even if
// the requesting browser disconnects. A scan alone needs no reservation.
async fn commit_pairing(
    state: &AppState,
    authorization: ConfigWriteAuthorization,
    working: Config,
    commit: ConfigWriteGuard,
) -> Result<RetainedConfigWrite, Box<Response>> {
    let reservation = working
        .dirty_paths
        .iter()
        .find_map(|path| zeroclaw_config::alias_refs::agent_alias_for_prop_path(path))
        .map(|alias| state.agent_lifecycle.reserve_config_mutation(alias))
        .transpose()
        .map_err(|_| error(StatusCode::CONFLICT, "The selected agent is being changed."))?;
    persist_and_swap_retaining(
        state,
        authorization,
        working,
        commit,
        reservation.into_iter().collect(),
        Vec::new(),
    )
    .await
    .map_err(Box::new)
}

/// Enable a saved login without starting another QR session or touching its
/// account file, cursor or sender grants.
pub(crate) async fn assign(
    State(state): State<AppState>,
    principal: RequestPrincipal,
    headers: HeaderMap,
    Json(request): Json<PairRequest>,
) -> Response {
    if wechat_pairing_operator(&principal, &headers).is_none() {
        return unauthenticated();
    }
    let commit = match begin_pairing_write(&state).await {
        Ok(commit) => commit,
        Err(message) => return error(StatusCode::CONFLICT, message),
    };
    let Ok(before) = pairing_snapshot(commit.current_config(), &request).await else {
        return error(
            StatusCode::CONFLICT,
            "Channel settings changed or could not be read. Reload before assigning.",
        );
    };
    let Some(progress) = saved_progress(&before, &request.alias)
        .filter(|status| request.agent.is_some() && !matches!(status, Progress::Expired))
    else {
        return error(
            StatusCode::BAD_REQUEST,
            "Select an agent for a linked WeChat account.",
        );
    };
    let reference = format!("wechat.{}", request.alias);
    let mut working = before.clone();
    if configure_pairing(&mut working, &request).is_err()
        || working.agent_for_channel(&reference) != request.agent.as_deref()
    {
        return error(
            StatusCode::CONFLICT,
            "Check the selected agent and existing channel bindings.",
        );
    }
    let authorization = match authorize_pairing(&principal, &before, &working, &commit) {
        Ok(authorization) => authorization,
        Err(denied) => return denied.into_response(),
    };
    // An online CLI account may only have a fallback route. A new explicit
    // assignment must be committed even if its listener is already running.
    if !matches!(progress, Progress::Linked)
        && before.agent_for_channel(&reference) == request.agent.as_deref()
    {
        return response(progress);
    }
    if let Err(err) = commit_pairing(&state, authorization, working, commit).await {
        return *err;
    }
    zeroclaw_runtime::health::mark_component_starting(&format!("channel:wechat.{}", request.alias));
    response(Progress::Enabling)
}

// A CLI binding may have changed the on-disk policy since the last
// reload. Read it under the commit guard, just like channel_bind.
async fn pairing_snapshot(mut config: Config, request: &PairRequest) -> Result<Config, ApplyError> {
    let disk = WeChatChannel::read_login_config(&config)
        .await
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::InvalidData {
                ApplyError::ConfigChanged
            } else {
                ApplyError::Save
            }
        })?;
    if let Some(name) = &request.agent {
        let Some(agent) = disk.agents.get(name).filter(|a| a.enabled) else {
            return Err(ApplyError::AgentUnavailable);
        };
        // The dirty path replaces the entire list, including non-WeChat routes.
        if !config
            .agents
            .get(name)
            .is_some_and(|a| a.enabled && a.channels == agent.channels)
            || (config
                .agent_for_channel(&format!("wechat.{}", request.alias))
                .is_none()
                && legacy_channels(&disk, &request.alias)
                    != legacy_channels(&config, &request.alias))
        {
            return Err(ApplyError::ConfigChanged);
        }
    }
    if PairTarget::read(&disk, &request.alias) != PairTarget::read(&config, &request.alias) {
        return Err(ApplyError::ConfigChanged);
    }
    config.peer_groups = disk.peer_groups;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;
    use std::sync::Arc;
    use zeroclaw_config::schema::AliasedAgentConfig;

    fn request(agent: &str) -> PairRequest {
        PairRequest {
            alias: "default".to_owned(),
            agent: Some(agent.to_owned()),
        }
    }

    #[test]
    fn reconnect_keeps_a_live_legacy_route_without_claiming_other_channels() {
        let root = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config
            .agents
            .insert("support".into(), AliasedAgentConfig::default());
        let old = config.channels.wechat.entry("default".into()).or_default();
        old.enabled = true;
        old.state_dir = Some(root.path().to_string_lossy().into_owned());
        std::fs::write(root.path().join("account.json"), br#"{"token":"fixture"}"#).unwrap();
        config
            .channels
            .telegram
            .entry("work".into())
            .or_default()
            .enabled = true;
        let mut req = request("support");
        req.agent = None;
        configure_pairing(&mut config, &req).unwrap();
        assert!(config.channels.wechat["default"].enabled);
        assert!(config.agents["support"].channels.is_empty());
        assert!(matches!(
            saved_progress(&config, "default"),
            Some(Progress::Ready | Progress::Enabling)
        ));
        config.channels.wechat.get_mut("default").unwrap().enabled = false;
        configure_pairing(&mut config, &req).unwrap();
        assert!(!config.channels.wechat["default"].enabled);
    }

    #[test]
    fn first_assignment_only_protects_enabled_compiled_routes() {
        let mut config = Config::default();
        config
            .agents
            .insert("support".into(), AliasedAgentConfig::default());
        config
            .channels
            .wechat
            .entry("old".into())
            .or_default()
            .enabled = true;
        config.channels.telegram.entry("unused".into()).or_default();
        let req = request("support");
        assert_eq!(legacy_channels(&config, "default"), ["wechat.old"]);
        configure_pairing(&mut config, &req).unwrap();
        assert!(config.agents["support"].channels.is_empty());
        assert!(!config.channels.wechat["default"].enabled);
        assert!(config.channels.wechat["old"].enabled);

        config.channels.wechat.get_mut("old").unwrap().enabled = false;
        config.channels.telegram.get_mut("unused").unwrap().enabled = true;
        assert_eq!(
            !legacy_channels(&config, "default").is_empty(),
            zeroclaw_channels::listing::is_channel_type_compiled("telegram")
        );
        config.channels.telegram.get_mut("unused").unwrap().enabled = false;
        configure_pairing(&mut config, &req).unwrap();
        assert!(config.channels.wechat["default"].enabled);
    }

    #[tokio::test]
    async fn assignment_refuses_a_stale_channel_list() {
        let root = tempfile::tempdir().unwrap();
        let mut config = Config {
            config_path: root.path().join("config.toml"),
            ..Config::default()
        };
        config
            .agents
            .insert("support".into(), AliasedAgentConfig::default());
        let updated = "[agents.support]\nchannels = ['telegram.work']\n";
        std::fs::write(&config.config_path, updated).unwrap();
        assert!(
            pairing_snapshot(config.clone(), &request("support"))
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(config.config_path).unwrap(),
            updated
        );
    }

    #[test]
    fn pairing_configures_only_the_selected_agent_and_preserves_other_channels() {
        let mut config = Config::default();
        config.agents.insert(
            "support".into(),
            AliasedAgentConfig {
                channels: vec![ChannelRef::new("telegram.default".to_owned())],
                ..AliasedAgentConfig::default()
            },
        );
        config
            .agents
            .insert("other".into(), AliasedAgentConfig::default());
        configure_pairing(&mut config, &request("support")).unwrap();
        configure_pairing(&mut config, &request("support")).unwrap();
        assert!(config.channels.wechat["default"].enabled);
        assert_eq!(
            config.agents["support"]
                .channels
                .iter()
                .map(ChannelRef::as_str)
                .collect::<Vec<_>>(),
            ["telegram.default", "wechat.default"]
        );
        assert!(configure_pairing(&mut config, &request("other")).is_err());
        assert!(config.agents["other"].channels.is_empty());
    }

    #[tokio::test]
    async fn login_without_an_agent_is_retained_until_explicit_assignment() {
        Box::pin(assert_saved_assignment(false)).await;
    }

    #[tokio::test]
    async fn assigning_a_running_legacy_account_persists_the_selected_owner() {
        Box::pin(assert_saved_assignment(true)).await;
    }

    async fn assert_saved_assignment(legacy: bool) {
        use crate::principal_gate::{ConfigRouteAuth, GatewayInboundAuth};
        use axum::body::Body;
        use tower::ServiceExt as _;
        use zeroclaw_config::pairing::{PairingCodePolicy, PairingGuard};
        use zeroclaw_runtime::daemon::GatewayReloadControls;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        let initial = format!(
            "schema_version = {}\n[channels.wechat.office]\nenabled = true\n",
            zeroclaw_config::migration::CURRENT_SCHEMA_VERSION
        );
        std::fs::write(&path, &initial).unwrap();
        let mut before: Config = toml::from_str(&initial).unwrap();
        before.config_path = path.clone();
        let mut working = before.clone();
        let req: PairRequest = serde_json::from_str(r#"{"alias":"office"}"#).unwrap();
        configure_pairing(&mut working, &req).unwrap();
        WeChatChannel::bind_login_sender(&mut working, &req.alias, "scanner@im.wechat", false)
            .unwrap();
        let login = root.path().join("account.json");
        let data = br#"{"token":"fixture","account_id":"fixture"}"#;
        std::fs::write(&login, data).unwrap();
        working.channels.wechat.get_mut("office").unwrap().state_dir =
            Some(root.path().to_string_lossy().into_owned());
        working.mark_dirty("channels.wechat.office.state_dir");
        working.save_dirty().await.unwrap();

        let mut saved: Config = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        saved.config_path = path.clone();
        assert!(saved.agents.is_empty());
        assert!(!saved.channels.wechat["office"].enabled);
        assert!(matches!(
            saved_progress(&saved, "office"),
            Some(Progress::Linked)
        ));
        assert_eq!(
            saved.peer_groups["wechat_office"].channel.as_str(),
            "wechat.office"
        );
        saved
            .agents
            .insert("support".into(), AliasedAgentConfig::default());
        saved.mark_dirty("agents.support");
        configure_pairing(&mut saved, &req).unwrap();
        assert!(saved.agents["support"].channels.is_empty());
        if legacy {
            saved
                .agents
                .insert("default".into(), AliasedAgentConfig::default());
            saved.mark_dirty("agents.default");
            saved.channels.wechat.get_mut("office").unwrap().enabled = true;
            saved.mark_dirty("channels.wechat.office.enabled");
            assert_eq!(
                active_channel_owner(&saved, "wechat.office").as_deref(),
                Some("default")
            );
        }
        saved.save_dirty().await.unwrap();

        // Exercise the authenticated assignment route against the saved
        // account. No QR session or running WeChat listener exists here.
        saved.gateway.require_pairing = true;
        saved.gateway.paired_tokens = vec!["zc_paired".into()];
        let pairing = Arc::new(PairingGuard::new(
            true,
            &saved.gateway.paired_tokens,
            PairingCodePolicy::default(),
        ));
        let auth = Arc::new(GatewayInboundAuth::from_config(&saved, Arc::clone(&pairing)).unwrap());
        let mut state = crate::api::tests::test_state(saved);
        state.pairing = pairing;
        state.reload_tx = Some(GatewayReloadControls::with_channel_generation(
            tokio::sync::watch::channel(false).0,
            tokio::sync::watch::channel(false).0,
            Arc::new(|| {}),
        ));
        let deleting = state
            .agent_lifecycle
            .begin_delete("support".to_owned())
            .unwrap();
        let router = crate::config_admin_router(ConfigRouteAuth::new(&auth, &state.config))
            .with_state(state);
        async fn read_options(router: &axum::Router) -> serde_json::Value {
            let request = axum::http::Request::get("/api/channels/wechat/pair?alias=office")
                .header(header::AUTHORIZATION, "Bearer zc_paired")
                .body(Body::empty())
                .unwrap();
            let res = router.clone().oneshot(request).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024)
                .await
                .unwrap();
            serde_json::from_slice(&bytes).unwrap()
        }
        let options = read_options(&router).await;
        assert!(options["owner"].is_null());
        assert_eq!(
            options["fallback_owner"].as_str(),
            legacy.then_some("default")
        );
        assert_eq!(options["legacy_channels"], serde_json::json!([]));
        let assign_request = || {
            axum::http::Request::post("/api/channels/wechat/assign")
                .header(header::AUTHORIZATION, "Bearer zc_paired")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"alias":"office","agent":"support"}"#))
                .unwrap()
        };
        let unchanged = std::fs::read(&path).unwrap();
        let denied = router.clone().oneshot(assign_request()).await.unwrap();
        assert_eq!(denied.status(), StatusCode::CONFLICT);
        assert_eq!(std::fs::read(&path).unwrap(), unchanged);
        assert_eq!(std::fs::read(&login).unwrap(), data);
        drop(deleting);
        let response = router.clone().oneshot(assign_request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

        let options = read_options(&router).await;
        assert_eq!(options["owner"], "support");
        assert!(options["fallback_owner"].is_null());
        let routed: Config = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(routed.agent_for_channel("wechat.office"), Some("support"));
        assert!(routed.channels.wechat["office"].enabled);
        assert_eq!(routed.peer_groups["wechat_office"].external_peers.len(), 1);
        assert!(matches!(
            saved_progress(&routed, "office"),
            Some(Progress::Enabling | Progress::Ready)
        ));
        assert_eq!(std::fs::read(login).unwrap(), data);
    }

    #[test]
    fn reconnect_preserves_an_existing_claim_even_if_the_agent_is_disabled() {
        let mut config = Config::default();
        config
            .agents
            .insert("support".into(), AliasedAgentConfig::default());
        configure_pairing(&mut config, &request("support")).unwrap();
        let login = PairRequest {
            alias: "default".into(),
            agent: None,
        };
        configure_pairing(&mut config, &login).unwrap();
        assert!(config.channels.wechat["default"].enabled);
        let original = PairTarget::read(&config, "default");
        config.channels.wechat.get_mut("default").unwrap().enabled = false;
        assert!(PairTarget::read(&config, "default") != original);
        configure_pairing(&mut config, &login).unwrap();
        assert!(!config.channels.wechat["default"].enabled);
        configure_pairing(&mut config, &request("support")).unwrap();
        assert!(config.channels.wechat["default"].enabled);
        config.agents.get_mut("support").unwrap().enabled = false;
        configure_pairing(&mut config, &login).unwrap();
        assert!(!config.channels.wechat["default"].enabled);
        assert_eq!(channel_owner(&config, "default"), Some("support"));
        let err = configure_pairing(&mut config, &request("support")).unwrap_err();
        assert_eq!(err.to_string(), "Select an enabled agent.");
    }

    #[tokio::test]
    async fn assigning_a_saved_login_requires_an_authenticated_operator() {
        let res = assign(
            State(crate::api::tests::test_state(Config::default())),
            None,
            HeaderMap::new(),
            Json(request("support")),
        )
        .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
}
