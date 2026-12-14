//! Dashboard-initiated WeChat account pairing. Short-lived QR credentials are
//! private to the initiating operator. The channel owns the account file.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroclaw_channels::listing::is_channel_type_compiled;
use zeroclaw_channels::login_events::LoginEvent;
use zeroclaw_channels::orchestrator::{
    active_channel_owner, enabled_agent_aliases, has_explicit_channel_bindings,
};
use zeroclaw_channels::wechat::{WeChatChannel, WeChatLogin, WeChatLoginState, login_qr_modules};
use zeroclaw_config::providers::ChannelRef;
use zeroclaw_config::schema::Config;

use crate::api::compiled_readiness_key_for_alias;
use crate::api_config::{RetainedConfigWrite, persist_and_swap_retaining};
use crate::principal_gate::{
    ConfigWriteAuthorization, ConfigWriteSet, RequestPrincipal, WriteDenied,
    authorize_config_write, require_config_operator, wechat_pairing_operator,
};
use crate::{AppState, ConfigWriteGuard};

const SESSION_LIFETIME: Duration = Duration::from_secs(15 * 60);

type Sessions = Mutex<HashMap<Uuid, Session>>;

#[derive(Clone, Default)]
pub(crate) struct PairingSession(Arc<Sessions>);

struct Session {
    id: Uuid,
    operator: String,
    request: PairRequest,
    created: Instant,
    cancel: CancellationToken,
    progress: Progress,
    login: Option<Arc<WeChatLogin>>,
    original: PairTarget,
}

impl Session {
    fn expire_if_needed(&mut self) {
        if !self.progress.is_terminal()
            && !matches!(self.progress, Progress::Applying)
            && self.created.elapsed() >= SESSION_LIFETIME
        {
            self.finish(Progress::Failed);
        }
    }

    fn finish(&mut self, progress: Progress) {
        self.cancel.cancel();
        self.login = None;
        self.progress = progress;
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct PairRequest {
    alias: String,
    agent: Option<String>,
    #[serde(default)]
    revoke_previous: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct PairTarget {
    channel: Option<zeroclaw_config::schema::WeChatConfig>,
    owner: Option<String>,
    grants: Option<zeroclaw_channels::wechat::WeChatScannerGrants>,
}

impl PairTarget {
    fn read(config: &Config, alias: &str) -> Self {
        Self {
            channel: config.channels.wechat.get(alias).cloned(),
            owner: channel_owner(config, alias).map(str::to_owned),
            grants: WeChatChannel::previous_grants(config, alias),
        }
    }

    fn guard_login(
        &self,
        config: &Config,
        alias: &str,
    ) -> Result<Option<std::fs::File>, ApplyError> {
        let guard =
            WeChatChannel::lock_existing_login(config, alias).map_err(|_| ApplyError::Save)?;
        if *self != Self::read(config, alias) {
            return Err(ApplyError::ConfigChanged);
        }
        Ok(guard)
    }
}

#[derive(Deserialize)]
pub(crate) struct StatusQuery {
    alias: String,
}

#[derive(Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Progress {
    Starting,
    Qr { modules: Vec<String> },
    Scanned,
    Confirmed,
    Applying,
    ApplyFailed,
    Rejected { reason: ApplyError },
    Linked,
    Enabling,
    Ready,
    Expired,
    Failed,
    Cancelled,
}

/// Only a transient save failure may reuse the confirmed credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ApplyError {
    Save,
    ConfigChanged,
    AgentUnavailable,
    SenderDenied,
    GrantConflict,
    PermissionDenied,
}

impl Progress {
    fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Linked
                | Self::Ready
                | Self::Expired
                | Self::Failed
                | Self::Cancelled
                | Self::Rejected { .. }
        )
    }
}

fn response(progress: Progress) -> Response {
    Json(progress).into_response()
}

fn started(id: Uuid) -> Response {
    Json(serde_json::json!({ "id": id })).into_response()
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

fn session_key(
    principal: &RequestPrincipal,
    headers: &HeaderMap,
    id: &str,
) -> Result<(String, Uuid), Box<Response>> {
    let operator =
        wechat_pairing_operator(principal, headers).ok_or_else(|| Box::new(unauthenticated()))?;
    let id = Uuid::parse_str(id).map_err(|_| Box::new(session_missing()))?;
    Ok((operator, id))
}

fn session_missing() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "This WeChat pairing session is no longer available.",
    )
}

impl PairingSession {
    // A config commit can replace the router while another alias is waiting
    // for a scan. Share only live sessions for this config across generations.
    pub(crate) fn for_config(path: &std::path::Path) -> Self {
        static LIVE: OnceLock<Mutex<HashMap<PathBuf, Weak<Sessions>>>> = OnceLock::new();
        let mut live = LIVE.get_or_init(Mutex::default).lock();
        live.retain(|_, value| value.strong_count() > 0);
        if let Some(sessions) = live.get(path).and_then(Weak::upgrade) {
            return Self(sessions);
        }
        let sessions = Self::default();
        live.insert(path.to_owned(), Arc::downgrade(&sessions.0));
        sessions
    }

    fn admit(&self, new: Session) -> Option<Response> {
        let mut sessions = self.0.lock();
        sessions.retain(|_, session| {
            session.expire_if_needed();
            !session.progress.is_terminal()
                || (session.created.elapsed() < SESSION_LIFETIME
                    && session.request.alias != new.request.alias)
        });
        if let Some(existing) = sessions
            .values()
            .find(|s| s.request.alias == new.request.alias)
        {
            if existing.operator == new.operator && existing.request == new.request {
                return Some(started(existing.id));
            }
            return Some(error(
                StatusCode::CONFLICT,
                "Another WeChat pairing is already in progress.",
            ));
        }
        sessions.insert(new.id, new);
        None
    }

    // Reject late callbacks after cancellation or replacement, including a
    // phone confirmation that raced the operator leaving the tab.
    fn update(&self, id: Uuid, change: impl FnOnce(&mut Session)) -> bool {
        let mut current = self.0.lock();
        let Some(session) = current.get_mut(&id).filter(|s| !s.cancel.is_cancelled()) else {
            return false;
        };
        change(session);
        true
    }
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
    let can_revoke_previous =
        available && WeChatChannel::can_revoke_previous(&config, &query.alias);
    Json(serde_json::json!({
        "available": available, "agents": agents, "owner": owner, "fallback_owner": fallback_owner,
        "legacy_channels": legacy, "linked": linked, "enabled": enabled, "online": online,
        "expired": expired, "can_revoke_previous": can_revoke_previous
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

pub(crate) async fn start(
    State(state): State<AppState>,
    axum::Extension(sessions): axum::Extension<PairingSession>,
    principal: RequestPrincipal,
    headers: HeaderMap,
    Json(request): Json<PairRequest>,
) -> Response {
    let Some(operator) = wechat_pairing_operator(&principal, &headers) else {
        return unauthenticated();
    };
    let commit = match begin_pairing_write(&state).await {
        Ok(commit) => commit,
        Err(message) => return error(StatusCode::CONFLICT, message),
    };
    let before = commit.current_config();
    let mut working = before.clone();
    if let Err(err) = configure_pairing(&mut working, &request) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    if let Err(denied) = authorize_pairing(&principal, &before, &working, &commit) {
        return denied.into_response();
    }
    let original = PairTarget::read(&before, &request.alias);
    let api_base_url = original
        .channel
        .as_ref()
        .and_then(|c| c.api_base_url.clone());
    drop(commit);

    let id = Uuid::new_v4();
    let created = Instant::now();
    let cancel = CancellationToken::new();
    if let Some(response) = sessions.admit(Session {
        id,
        operator,
        request,
        created,
        cancel: cancel.clone(),
        progress: Progress::Starting,
        login: None,
        original,
    }) {
        return response;
    }

    zeroclaw_spawn::spawn!(async move {
        let login = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            result = tokio::time::timeout(SESSION_LIFETIME, WeChatChannel::pair(api_base_url, |event| {
                let progress = match event {
                    LoginEvent::Qr { payload, .. } => Progress::Qr { modules: login_qr_modules(payload)? },
                    LoginEvent::Scanned => Progress::Scanned,
                    LoginEvent::Expired { .. } => Progress::Starting,
                    _ => return Ok(()),
                };
                sessions.update(id, |session| session.progress = progress);
                Ok(())
            })) => result,
        };
        let login = match login {
            Ok(Ok(login)) if login.user_id().is_some() => Arc::new(login),
            _ => {
                sessions.update(id, |session| session.finish(Progress::Failed));
                return;
            }
        };
        // The dashboard activates this login on the current gateway. Holding
        // the submitting AppState here would pin a retired config generation.
        if !sessions.update(id, |session| {
            session.login = Some(login);
            session.progress = Progress::Confirmed;
        }) {
            return;
        }
        let remaining = SESSION_LIFETIME.saturating_sub(created.elapsed());
        tokio::select! {
            () = cancel.cancelled() => {}
            () = tokio::time::sleep(remaining) => {
                sessions.update(id, Session::expire_if_needed);
            }
        }
    });
    started(id)
}

pub(crate) async fn status(
    State(state): State<AppState>,
    axum::Extension(sessions): axum::Extension<PairingSession>,
    principal: RequestPrincipal,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<StatusQuery>,
) -> Response {
    let (operator, id) = match session_key(&principal, &headers, &id) {
        Ok(key) => key,
        Err(error) => return *error,
    };

    if let Some(session) = sessions.0.lock().get_mut(&id) {
        if session.operator != operator || session.request.alias != query.alias {
            return session_missing();
        }
        session.expire_if_needed();
        if !matches!(session.progress, Progress::Linked) {
            return response(session.progress.clone());
        }
    }

    // A successful activation reloads the Gateway. The pairing directory
    // saved in canonical config is the receipt, so polling survives reload
    // without replaying a QR code or persisting a separate session record.
    committed_progress(&state.config.read(), &query.alias, id)
        .map_or_else(session_missing, response)
}

pub(crate) async fn cancel(
    axum::Extension(sessions): axum::Extension<PairingSession>,
    principal: RequestPrincipal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (operator, id) = match session_key(&principal, &headers, &id) {
        Ok(key) => key,
        Err(error) => return *error,
    };
    let mut current = sessions.0.lock();
    let Some(session) = current
        .get_mut(&id)
        .filter(|session| session.operator == operator)
    else {
        return session_missing();
    };
    if session.progress.is_terminal() {
        return response(session.progress.clone());
    }
    if matches!(session.progress, Progress::Applying) {
        return error(
            StatusCode::CONFLICT,
            "WeChat activation has already started.",
        );
    }
    session.finish(Progress::Cancelled);
    response(Progress::Cancelled)
}

pub(crate) async fn activate(
    State(state): State<AppState>,
    axum::Extension(sessions): axum::Extension<PairingSession>,
    principal: RequestPrincipal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (operator, id) = match session_key(&principal, &headers, &id) {
        Ok(key) => key,
        Err(error) => return *error,
    };
    let (request, login, original) = {
        let mut current = sessions.0.lock();
        let Some(session) = current
            .get_mut(&id)
            .filter(|session| session.operator == operator)
        else {
            return session_missing();
        };
        session.expire_if_needed();
        if !matches!(
            session.progress,
            Progress::Confirmed | Progress::ApplyFailed
        ) {
            return response(session.progress.clone());
        }
        let Some(login) = session.login.clone() else {
            return response(Progress::Failed);
        };
        session.progress = Progress::Applying;
        (session.request.clone(), login, session.original.clone())
    };
    zeroclaw_spawn::spawn!(async move {
        let progress = match state.begin_config_commit().await {
            // A reload won the race. The next poll will retry the same
            // confirmed login against the replacement gateway.
            Err(_) => Progress::Confirmed,
            Ok(commit) => {
                match persist_pairing(&state, commit, principal, id, &request, &original, &login)
                    .await
                {
                    Ok(()) => Progress::Linked,
                    Err(ApplyError::Save) => Progress::ApplyFailed,
                    Err(reason) => Progress::Rejected { reason },
                }
            }
        };
        sessions.update(id, |session| {
            if progress.is_terminal() {
                session.finish(progress);
            } else {
                session.progress = progress;
                session.expire_if_needed();
            }
        });
    });
    response(Progress::Applying)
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

fn grant_scanner(
    config: &mut Config,
    request: &PairRequest,
    user: &str,
    previous: Option<zeroclaw_channels::wechat::WeChatScannerGrants>,
) -> Result<Option<String>, ApplyError> {
    WeChatChannel::bind_verified_sender(
        config,
        &request.alias,
        user,
        request.revoke_previous,
        previous,
    )
    .map_err(|_| {
        if WeChatChannel::sender_deny_conflict(config, &request.alias, user).is_some() {
            ApplyError::SenderDenied
        } else {
            ApplyError::GrantConflict
        }
    })
}

async fn persist_pairing(
    state: &AppState,
    commit: ConfigWriteGuard,
    principal: RequestPrincipal,
    id: Uuid,
    request: &PairRequest,
    original: &PairTarget,
    login: &WeChatLogin,
) -> Result<(), ApplyError> {
    let before = pairing_snapshot(commit.current_config(), request).await?;
    let previous = original.guard_login(&before, &request.alias)?;
    let mut working = before.clone();

    configure_pairing(&mut working, request).map_err(|_| ApplyError::ConfigChanged)?;
    let grant = grant_scanner(
        &mut working,
        request,
        login.user_id().ok_or(ApplyError::SenderDenied)?,
        original.grants.clone(),
    )?;
    working.mark_dirty(&format!("channels.wechat.{}.state_dir", request.alias));
    let authorization = authorize_pairing(&principal, &before, &working, &commit)
        .map_err(|_| ApplyError::PermissionDenied)?;
    let staged = login
        .stage(&mut working, &request.alias, id, grant)
        .map_err(|_| ApplyError::Save)?;
    let enabled = working.channels.wechat[&request.alias].enabled;
    let _committed = commit_pairing(state, authorization, working, commit)
        .await
        .map_err(|err| match err.status() {
            StatusCode::CONFLICT => ApplyError::ConfigChanged,
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => ApplyError::PermissionDenied,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => ApplyError::ConfigChanged,
            _ => ApplyError::Save,
        })?;
    drop(previous);
    staged.commit(&before, &request.alias).await;
    if enabled {
        zeroclaw_runtime::health::mark_component_starting(&format!(
            "channel:wechat.{}",
            request.alias
        ));
    }
    Ok(())
}

fn committed_progress(config: &Config, alias: &str, id: Uuid) -> Option<Progress> {
    let (committed, _) = WeChatChannel::managed_pairing(config, alias)?;
    if committed != id {
        return None;
    }
    saved_progress(config, alias)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;
    use zeroclaw_channels::listing::QrPairingChannel;
    use zeroclaw_channels::login_relink::relink;
    use zeroclaw_channels::orchestrator::bind_channel_identity_into;
    use zeroclaw_channels::wechat::PAIRING_ROOT;
    use zeroclaw_config::schema::AliasedAgentConfig;

    fn request(agent: &str) -> PairRequest {
        PairRequest {
            alias: "default".to_owned(),
            agent: Some(agent.to_owned()),
            revoke_previous: false,
        }
    }

    #[test]
    fn pairing_is_per_alias_and_survives_router_replacement() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        let sessions = PairingSession::for_config(&path);
        let make = |alias: &str, operator: &str| Session {
            id: Uuid::new_v4(),
            operator: operator.into(),
            request: PairRequest {
                alias: alias.into(),
                ..request("support")
            },
            created: Instant::now(),
            cancel: CancellationToken::new(),
            progress: Progress::Starting,
            login: None,
            original: PairTarget::read(&Config::default(), alias),
        };
        let a = make("a", "first");
        let id = a.id;
        assert!(sessions.admit(a).is_none());
        let replacement = PairingSession::for_config(&path);
        assert!(replacement.admit(make("b", "second")).is_none());
        assert_eq!(
            replacement.admit(make("a", "first")).unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            replacement.admit(make("a", "second")).unwrap().status(),
            StatusCode::CONFLICT
        );
        assert!(replacement.update(id, |s| s.finish(Progress::Cancelled)));
        assert!(replacement.admit(make("a", "second")).is_none());
        assert!(!sessions.update(id, |_| panic!("stale scan")));
        assert_eq!(sessions.0.lock().len(), 2);
        assert!(
            PairingSession::for_config(&root.path().join("other.toml"))
                .0
                .lock()
                .is_empty()
        );
    }

    #[test]
    fn rebind_only_retires_the_prior_scanners_own_grant() {
        let root = tempfile::tempdir().unwrap();
        let dir = root
            .path()
            .join(PAIRING_ROOT)
            .join(format!("{}-test", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut before = Config {
            data_dir: root.path().to_owned(),
            config_path: root.path().join("config.toml"),
            ..Config::default()
        };
        let mut req = request("support");
        req.agent = None;
        configure_pairing(&mut before, &req).unwrap();
        before.channels.wechat.get_mut("default").unwrap().state_dir =
            Some(dir.to_string_lossy().into_owned());
        for peer in ["scanner", "manual"] {
            bind_channel_identity_into(&mut before, "wechat", "default", peer).unwrap();
        }
        let group = "wechat_default";
        let account = dir.join("account.json");
        std::fs::write(
            &account,
            br#"{"user_id":"scanner","dashboard_grant":"wechat_default"}"#,
        )
        .unwrap();
        let mut same = before.clone();
        assert_eq!(
            WeChatChannel::bind_login_sender(&mut same, &req.alias, "scanner", false)
                .unwrap()
                .as_deref(),
            Some(group)
        );
        relink(QrPairingChannel::WeChat, &before, &req.alias).unwrap();
        assert!(!account.exists());
        assert!(!WeChatChannel::has_persisted_login(&dir));
        assert!(!WeChatChannel::can_revoke_previous(&before, &req.alias));
        let mut changed = before.clone();
        assert_eq!(
            WeChatChannel::bind_login_sender(&mut changed, &req.alias, "new", false)
                .unwrap()
                .as_deref(),
            Some(group)
        );
        let peers = |cfg: &Config| {
            cfg.peer_groups[group]
                .external_peers
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(peers(&changed), ["manual", "new"]);
        std::fs::write(&account, br#"{"user_id":"scanner"}"#).unwrap();
        let mut legacy = before.clone();
        assert!(
            WeChatChannel::bind_login_sender(&mut legacy, &req.alias, "manual", false)
                .unwrap()
                .is_none()
        );
        assert_eq!(peers(&legacy), ["scanner", "manual"]);
        assert!(WeChatChannel::can_revoke_previous(&legacy, &req.alias));
        WeChatChannel::bind_login_sender(&mut legacy, &req.alias, "new", true).unwrap();
        assert_eq!(peers(&legacy), ["manual", "new"]);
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
    fn a_cli_relink_at_the_same_path_invalidates_the_pending_revocation() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            config_path: root.path().join("config.toml"),
            ..Config::default()
        };
        cfg.channels
            .wechat
            .entry("default".into())
            .or_default()
            .state_dir = Some(root.path().to_string_lossy().into_owned());
        let file = root.path().join("account.json");
        std::fs::write(&file, br#"{"user_id":"first"}"#).unwrap();
        for user in ["first", "second"] {
            bind_channel_identity_into(&mut cfg, "wechat", "default", user).unwrap();
        }
        let original = PairTarget::read(&cfg, "default");
        let lock = original.guard_login(&cfg, "default").unwrap();
        assert!(relink(QrPairingChannel::WeChat, &cfg, "default").is_err());
        drop(lock);
        for replacement in [
            r#"{"user_id":"first","dashboard_grant":"wechat_default"}"#,
            r#"{"user_id":"second"}"#,
        ] {
            std::fs::write(&file, replacement).unwrap();
            assert!(matches!(
                original.guard_login(&cfg, "default"),
                Err(ApplyError::ConfigChanged)
            ));
        }
        assert_eq!(
            cfg.channel_external_peers("wechat", "default"),
            ["first", "second"]
        );
    }

    #[tokio::test]
    async fn scan_without_agent_rejects_changed_or_deleted_wechat_settings() {
        let root = tempfile::tempdir().unwrap();
        let mut config = Config {
            config_path: root.path().join("config.toml"),
            ..Config::default()
        };
        config
            .channels
            .wechat
            .entry("default".into())
            .or_default()
            .enabled = true;
        let req = PairRequest {
            agent: None,
            ..request("support")
        };
        for updated in [
            "",
            "[channels.wechat.default]\nenabled = false",
            "[channels.wechat.default]\nenabled = true\nstate_dir = 'moved'",
            "[channels.wechat.default]\nenabled = true\ncdn_base_url = 'https://cdn.example.org'",
            "[channels.wechat.default]\nenabled = true\napi_base_url = 'https://example.org'",
            "[channels.wechat.default]\nenabled = true\n[agents.other]\nchannels = ['wechat.default']",
        ] {
            let _: Config = toml::from_str(updated).unwrap();
            std::fs::write(&config.config_path, updated).unwrap();
            assert!(
                matches!(
                    pairing_snapshot(config.clone(), &req).await,
                    Err(ApplyError::ConfigChanged)
                ),
                "{updated}"
            );
            assert_eq!(
                std::fs::read_to_string(&config.config_path).unwrap(),
                updated
            );
        }
    }

    #[tokio::test]
    async fn pairing_honors_on_disk_grants_and_denials_added_after_start() {
        let root = tempfile::tempdir().unwrap();
        let mut config = Config {
            config_path: root.path().join("config.toml"),
            ..Config::default()
        };
        config.channels.wechat.entry("default".into()).or_default();
        std::fs::write(
            &config.config_path,
            r#"
            [channels.wechat.default]
            [peer_groups.team]
            channel = "wechat.default"
            external_peers = ["manual"]
            ignore = ["blocked"]
        "#,
        )
        .unwrap();
        let mut req = request("support");
        req.agent = None;
        let mut current = pairing_snapshot(config, &req).await.unwrap();
        assert_eq!(
            grant_scanner(&mut current, &req, "blocked", None),
            Err(ApplyError::SenderDenied)
        );
        grant_scanner(&mut current, &req, "scanner", None).unwrap();
        let peers = &current.peer_groups["team"].external_peers;
        assert_eq!(
            peers.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
            ["manual", "scanner"]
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

    #[test]
    fn online_requires_a_live_listener_for_the_selected_alias_and_an_enabled_owner() {
        let root = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: root.path().to_owned(),
            ..Config::default()
        };
        config
            .agents
            .insert("support".into(), AliasedAgentConfig::default());
        let mut target = request("support");
        target.alias = "dashboard_test".into();
        configure_pairing(&mut config, &target).unwrap();
        let mut other = request("support");
        other.alias = "dashboard_other".into();
        configure_pairing(&mut config, &other).unwrap();
        let id = Uuid::new_v4();
        let account = root.path().join(PAIRING_ROOT).join(format!("{id}-test"));
        std::fs::create_dir_all(&account).unwrap();
        for alias in [&target.alias, &other.alias] {
            config.channels.wechat.get_mut(alias).unwrap().state_dir =
                Some(account.to_str().unwrap().into());
        }
        zeroclaw_runtime::health::mark_component_starting("channel:wechat.dashboard_other");
        zeroclaw_runtime::health::mark_component_ok("channel:wechat.dashboard_test");
        assert!(committed_progress(&config, &target.alias, id).is_none());
        std::fs::write(account.join("account.json"), br#"{"token":"fixture"}"#).unwrap();
        assert!(committed_progress(&config, &target.alias, Uuid::new_v4()).is_none());
        assert!(saved_progress(&config, "missing").is_none());
        assert!(matches!(
            committed_progress(&config, &target.alias, id),
            Some(Progress::Ready)
        ));
        assert!(matches!(
            saved_progress(&config, &other.alias),
            Some(Progress::Enabling)
        ));
        config.agents.get_mut("support").unwrap().enabled = false;
        assert!(matches!(
            saved_progress(&config, &target.alias),
            Some(Progress::Linked)
        ));
        std::fs::write(
            account.join("account.json"),
            br#"{"expired_at":"2026-12-12T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(matches!(
            committed_progress(&config, &target.alias, id),
            Some(Progress::Expired)
        ));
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
        assert!(Progress::Linked.is_terminal());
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
            revoke_previous: false,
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

    #[tokio::test]
    async fn new_wechat_grant_persists_its_channel_scope() {
        let root = tempfile::tempdir().unwrap();
        let mut before = Config {
            config_path: root.path().join("config.toml"),
            ..Config::default()
        };
        before
            .agents
            .insert("support".into(), AliasedAgentConfig::default());
        std::fs::write(
            &before.config_path,
            format!(
                "schema_version = {}\n[agents.support]\n",
                zeroclaw_config::migration::CURRENT_SCHEMA_VERSION
            ),
        )
        .unwrap();

        let mut working = before.clone();
        configure_pairing(&mut working, &request("support")).unwrap();
        WeChatChannel::bind_login_sender(&mut working, "default", "scanner@im.wechat", false)
            .unwrap();
        working.save_dirty().await.unwrap();

        let raw = std::fs::read_to_string(&before.config_path).unwrap();
        let saved: Config = toml::from_str(&raw).unwrap();
        assert!(saved.channels.wechat["default"].enabled);
        assert_eq!(
            saved.agents["support"].channels[0].as_str(),
            "wechat.default"
        );
        assert_eq!(
            saved.peer_groups["wechat_default"].channel.as_str(),
            "wechat.default"
        );
        assert_eq!(saved.peer_groups["wechat_default"].external_peers.len(), 1);
    }

    #[tokio::test]
    async fn open_dashboard_cannot_reveal_pairing_qr() {
        let id = Uuid::new_v4();
        let sessions = PairingSession::default();
        sessions.0.lock().insert(
            id,
            Session {
                id,
                operator: "test-operator".into(),
                request: request("support"),
                created: Instant::now(),
                cancel: CancellationToken::new(),
                progress: Progress::Qr {
                    modules: vec!["test-qr".into()],
                },
                login: None,
                original: PairTarget::read(&Config::default(), "default"),
            },
        );
        let response = status(
            State(crate::api::tests::test_state(Config::default())),
            axum::Extension(sessions),
            None,
            HeaderMap::new(),
            Path(id.to_string()),
            Query(StatusQuery {
                alias: "default".to_owned(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("test-qr"));
    }

    #[tokio::test]
    async fn missing_agent_and_grant_conflict_cannot_retry_a_stale_login() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        let raw = "[channels.wechat.default]\n[peer_groups.wechat_default]\nchannel='telegram.main'\nexternal_peers=['manual']\n";
        std::fs::write(&path, raw).unwrap();
        let mut config: Config = toml::from_str(raw).unwrap();
        config.config_path = path;
        let req = request("removed");
        assert!(matches!(
            pairing_snapshot(config.clone(), &req).await,
            Err(ApplyError::AgentUnavailable)
        ));
        let reason = grant_scanner(&mut config, &req, "scanner", None).unwrap_err();
        assert_eq!(reason, ApplyError::GrantConflict);
        assert!(Progress::Rejected { reason }.is_terminal());
        assert!(!Progress::ApplyFailed.is_terminal());
        assert_eq!(
            config.channel_external_peers("telegram", "main"),
            ["manual"]
        );
    }
}
