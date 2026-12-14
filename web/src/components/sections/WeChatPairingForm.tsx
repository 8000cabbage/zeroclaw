import { usePolling } from "@/hooks/usePolling";
import { useCallback, useEffect, useRef, useState } from "react";
import { Check } from "lucide-react";
import { Badge, Button, Card } from "@/components/ui";
import ReloadDaemonButton from "./ReloadDaemonButton";
import {
  HttpError,
  activateWeChatPairing,
  assignWeChatAgent,
  cancelWeChatPairing,
  getWeChatPairingOptions,
  getWeChatPairingStatus,
  startWeChatPairing,
  type WeChatPairingOptions,
  type WeChatPairingStatus,
} from "@/lib/api";
import { t } from "@/lib/i18n";

function PairingQr({ modules }: { modules: string[] }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const context = canvas.current?.getContext("2d");
    if (!context) return;
    context.fillStyle = "white";
    context.fillRect(0, 0, modules.length, modules.length);
    context.fillStyle = "black";
    modules.forEach((row, y) => {
      Array.from(row).forEach((bit, x) => {
        if (bit === "1") context.fillRect(x, y, 1, 1);
      });
    });
  }, [modules]);
  return (
    <canvas
      ref={canvas}
      width={modules.length}
      height={modules.length}
      role="img"
      aria-label={t("wechat_pair.qr_label")}
      className="h-auto w-56 max-w-full bg-white [image-rendering:pixelated]"
    />
  );
}

const STATUS_RETRY_WINDOW_MS = 20_000;

function isStatusUnavailable(cause: unknown): boolean {
  return cause instanceof TypeError || (cause instanceof HttpError && cause.status === 503);
}

function pairingRequestError(cause: unknown): string {
  if (cause instanceof HttpError) {
    if (cause.status === 403) return t("wechat_pair.unavailable");
    if (cause.status === 404) return t("wechat_pair.expired");
    if (cause.status === 409) return t("wechat_pair.busy");
  }
  return t(isStatusUnavailable(cause) ? "wechat_pair.request_failed" : "wechat_pair.load_failed");
}

function waitForNextPoll(): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, 1_000));
}

interface PairingOperation {
  id?: string;
  abort: AbortController;
  cancelRequested?: boolean;
}

export default function WeChatPairingForm({
  alias,
  onReady,
}: {
  alias: string;
  onReady: () => void;
}) {
  const [options, setOptions] = useState<WeChatPairingOptions>();
  const [agent, setAgent] = useState("");
  const [progress, setProgress] = useState<WeChatPairingStatus>();
  const [failure, setError] = useState<string | { assignment: string }>();
  const error = typeof failure === "string" ? failure : failure && t("wechat_pair.assign_failed");
  const [canResume, setCanResume] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [revokePrevious, setRevokePrevious] = useState(false);
  const active = useRef<PairingOperation | null>(null);

  // The form is keyed by alias. Initial load, visibility and focus all use
  // one read. A slow response must not replace a newer scan or assignment.
  const idle = useRef<AbortController | null>(null);
  const linked = options?.linked;
  const refresh = useCallback(async () => {
    if (idle.current || active.current || document.hidden) return;
    const abort = new AbortController();
    idle.current = abort;
    try {
      const current = await getWeChatPairingOptions(alias, abort.signal);
      if (abort.signal.aborted) return;
      setOptions(current);
      setAgent((selected) => current.owner ?? (current.agents.includes(selected) ? selected : ""));
      // A delayed config write can complete after a failed POST. Only clear
      // the matching assignment error, never a scan or permission error.
      if (linked === undefined) setError(undefined);
      else if (current.linked && current.enabled && current.owner) {
        setError((old) => typeof old === "object" && old.assignment === current.owner ? undefined : old);
      }
      if (current.online || !current.linked || !current.enabled) setCanResume(false);
      if (!current.online) setProgress((old) => old?.status === "ready" ? undefined : old);
      if (!current.can_revoke_previous) setRevokePrevious(false);
    } catch (cause) {
      if (!abort.signal.aborted && linked === undefined) {
        const unsupported = cause instanceof HttpError && cause.status === 404;
        setError(t(unsupported ? "wechat_pair.unsupported" : "wechat_pair.load_failed"));
      }
    } finally {
      if (idle.current === abort) idle.current = null;
    }
  }, [alias, linked]);
  usePolling(refresh, 20_000, [alias]);
  useEffect(() => {
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, [refresh]);
  useEffect(() => () => {
    idle.current?.abort();
    idle.current = null;
    const operation = active.current;
    active.current = null;
    operation?.abort.abort();
    if (operation?.id) void cancelWeChatPairing(operation.id).catch(() => {});
  }, [alias]);

  // A rejection ends the session. Refresh the choices (an agent may have
  // disappeared) without replacing the specific message with a fetch error.
  async function rejected(reason: string, signal: AbortSignal) {
    const current = await getWeChatPairingOptions(alias, signal).catch(() => undefined);
    if (signal.aborted) return;
    if (current) setOptions(current);
    active.current = null;
    setAgent(current?.owner ?? "");
    setRevokePrevious(false);
    setReconnecting(false);
    setProgress(undefined);
    setError(t("wechat_pair.rejected." + reason));
  }

  // The pairing receipt identifies the operation. The saved options are
  // authoritative for the owner, enabled flag and listener health.
  async function follow(id: string | undefined, signal: AbortSignal) {
    let enablingSince: number | undefined;
    let unavailableSince: number | undefined;
    while (!signal.aborted) {
      try {
        let next: WeChatPairingStatus = id
          ? await getWeChatPairingStatus(id, alias, signal)
          : { status: "enabling" };
        if (signal.aborted) return;
        if (id && next.status === "confirmed") {
          setProgress({ status: "applying" });
          next = await activateWeChatPairing(id, signal);
          if (signal.aborted) return;
        }
        if (next.status === "rejected") return rejected(next.reason, signal);
        if (next.status === "enabling") enablingSince ??= Date.now();
        const slow = next.status === "enabling" && enablingSince !== undefined && Date.now() - enablingSince >= 90_000;
        if (!id || slow || next.status === "linked" || next.status === "ready" || next.status === "expired") {
          const current = await getWeChatPairingOptions(alias, signal);
          if (signal.aborted) return;
          setOptions(current);
          const wrongOwner = !id && (current.owner !== agent || !current.enabled);
          if (wrongOwner || !current.linked || current.online || slow || next.status !== "enabling") {
            active.current = null;
            setReconnecting(false);
            setAgent(current.owner ?? "");
            setRevokePrevious(false);
            setProgress(current.online ? { status: "ready" } : undefined);
            if (!current.expired && !current.legacy_channels?.length && (wrongOwner || !current.linked)) {
              setError(wrongOwner ? { assignment: agent } : t("wechat_pair.load_failed"));
              return;
            }
            // A slow listener is already saved. Return to the normal card
            // and its background health checks instead of freezing the poll.
            setCanResume(slow && current.linked && current.enabled && !current.online);
            onReady();
            return;
          }
        }
        unavailableSince = undefined;
        setReconnecting(false);
        setProgress(next.status === "confirmed" ? { status: "applying" } : next);
        if (next.status === "apply_failed") return;
        if (next.status === "failed" || next.status === "cancelled") {
          active.current = null;
          return;
        }
      } catch (cause) {
        if (signal.aborted) return;
        if (!isStatusUnavailable(cause)) throw cause;
        unavailableSince ??= Date.now();
        if (Date.now() - unavailableSince >= STATUS_RETRY_WINDOW_MS) throw cause;
        setReconnecting(true);
      }
      await waitForNextPoll();
    }
  }

  async function run(action: "scan" | "assign" | "retry" | "check") {
    idle.current?.abort();
    idle.current = null;
    const fresh = action === "scan" || action === "assign";
    if (fresh) active.current?.abort.abort();
    const operation: PairingOperation = (!fresh && active.current) || { abort: new AbortController() };
    active.current = operation;
    const { signal } = operation.abort;
    setError(undefined);
    setCanResume(false);
    setReconnecting(false);
    try {
      if (action === "assign") {
        setProgress({ status: "enabling" });
        // A config write can replace the gateway before the POST returns.
        // Read back the owner rather than submitting a second assignment.
        try {
          await assignWeChatAgent(alias, agent);
        } catch (cause) {
          if (!isStatusUnavailable(cause) && !(cause instanceof HttpError && cause.status === 409)) throw cause;
        }
      } else if (action === "scan") {
        setProgress({ status: "starting" });
        const selected = chooseAgent && !options?.linked && agent ? agent : undefined;
        const { id } = await startWeChatPairing(alias, selected, options?.can_revoke_previous && revokePrevious);
        operation.id = id;
        if (signal.aborted) {
          await cancelWeChatPairing(id).catch(() => {});
          return;
        }
        if (operation.cancelRequested) return confirmCancel(id, signal);
      } else if (action === "retry" && operation.id) {
        setProgress({ status: "applying" });
        await activateWeChatPairing(operation.id, signal);
      }
      await follow(operation.id, signal);
    } catch (cause) {
      if (signal.aborted) return;
      setReconnecting(false);
      setCancelling(false);
      if (action === "assign") {
        active.current = null;
        setError({ assignment: agent });
        setProgress(undefined);
        return;
      }
      setError(pairingRequestError(cause));
      const ended = cause instanceof HttpError && [403, 404].includes(cause.status);
      if (ended || (fresh && !operation.id)) {
        active.current = null;
        setProgress({ status: "failed" });
      } else {
        setCanResume(true);
      }
    }
  }

  async function confirmCancel(id: string, signal: AbortSignal) {
    let result: WeChatPairingStatus | undefined;
    try {
      result = await cancelWeChatPairing(id) ?? { status: "cancelled" };
    } catch (cause) {
      if (signal.aborted) return;
      // A commit can beat DELETE, or replace the gateway. Read the receipt
      // for this exact session before reporting the outcome.
      if (!(cause instanceof HttpError && (cause.status === 409 || cause.status === 404))) {
        setCancelling(false);
        setError(t("wechat_pair.cancel_unknown"));
        setCanResume(true);
        return;
      }
    }
    if (signal.aborted) return;
    setCancelling(false);
    if (result?.status === "rejected") return rejected(result.reason, signal);
    if (!result || result.status === "linked" || result.status === "ready") {
      await run("check");
      return;
    }
    active.current = null;
    setProgress(result);
  }

  function cancel() {
    const operation = active.current;
    if (!operation || cancelling) return;
    operation.cancelRequested = true;
    setCancelling(true);
    setProgress({ status: "starting" });
    setError(undefined);
    setCanResume(false);
    setReconnecting(false);
    // If POST has not returned yet, start() will cancel the id it receives.
    if (!operation.id) return;
    operation.abort.abort();
    operation.abort = new AbortController();
    void confirmCancel(operation.id, operation.abort.signal);
  }

  if (!options) return error ? <p className="mb-4 text-sm text-status-error" role="alert">{error}</p> : null;

  const phase = progress?.status;
  const mayStart = !phase || phase === "cancelled" || phase === "ready" || phase === "failed";
  const mayCancel = !cancelling && (phase === "starting" || phase === "qr" || phase === "scanned"
    || phase === "apply_failed");
  const legacyChannels = options.legacy_channels?.join(", ");
  const chooseAgent = !legacyChannels && !options.owner && options.agents.length > 0;
  const route = options.owner ?? options.fallback_owner;
  const routeLabel = options.fallback_owner ? "wechat_pair.fallback" : "wechat_pair.agent";
  const pending = options.linked && !options.owner;
  const ownerDisabled = options.owner && !options.agents.includes(options.owner);
  const canEnable = options.linked && options.owner && !ownerDisabled && !options.enabled;
  const offline = options.linked && options.enabled && route && !ownerDisabled && !options.online;
  const badge = options.expired ? "wechat_pair.login_expired"
    : options.online ? "wechat_pair.online" : offline ? "wechat_pair.offline"
    : options.linked ? "wechat_pair.linked" : "wechat_pair.unlinked";

  return (
    <Card className="max-w-2xl space-y-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2" aria-live="polite">
          <h3 className="font-semibold text-pc-text">{t("wechat_pair.title")}</h3>
          {mayStart && (
            <Badge tone={options.expired || offline ? "warn" : options.linked ? "ok" : "neutral"}>
              {options.linked && !offline && <Check className="h-3 w-3" aria-hidden="true" />}
              {t(badge)}
            </Badge>
          )}
          {(route || (!mayStart && agent)) && (
            <span className="break-all text-xs text-pc-text-muted">{t(routeLabel)} · {route ?? agent}</span>
          )}
        </div>
        {options.available && mayStart && options.linked && (
          <Button variant="ghost" size="sm" onClick={() => void run("scan")}>
            {t("wechat_pair.reconnect")}
          </Button>
        )}
      </div>
      {!options.available && <p className="text-pc-text-muted">{t("wechat_pair.unavailable")}</p>}
      {options.available && mayStart && options.can_revoke_previous && (
        <label className="flex items-center gap-2 text-xs text-pc-text-muted">
          <input type="checkbox" checked={revokePrevious} onChange={(event) => setRevokePrevious(event.target.checked)} />
          {t("wechat_pair.revoke_previous")}
        </label>
      )}
      {options.available && mayStart && (!options.linked || chooseAgent || canEnable) && (
        <div className="flex flex-wrap items-center gap-3">
          {chooseAgent && (
            <select
              aria-label={t("wechat_pair.agent")}
              className="input-electric min-w-40 px-3 py-2"
              value={agent}
              onChange={(event) => setAgent(event.target.value)}
            >
              <option value="">{t(pending ? "wechat_pair.select_agent" : "wechat_pair.later")}</option>
              {options.agents.map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          )}
          {((pending && chooseAgent) || canEnable) && (
            <Button disabled={!options.agents.includes(agent)} onClick={() => void run("assign")}>
              {t(canEnable ? "wechat_pair.enable" : "wechat_pair.assign")}
            </Button>
          )}
          {!options.linked && (
            <Button onClick={() => void run("scan")}>{t(options.expired ? "wechat_pair.reconnect" : "wechat_pair.connect")}</Button>
          )}
        </div>
      )}
      {progress?.status === "qr" && <PairingQr modules={progress.modules} />}
      {mayStart && options.available && (!options.online || legacyChannels) && !error && (
        <p className="text-xs text-pc-text-muted">
          {legacyChannels ? <>{t("wechat_pair.legacy_routes")} <span className="break-all">{legacyChannels}</span></>
            : t(options.expired ? "wechat_pair.expired_hint" : !options.linked ? "wechat_pair.hint"
            : pending ? (chooseAgent ? "wechat_pair.assign_hint" : "wechat_pair.create_agent")
            : ownerDisabled ? "wechat_pair.owner_disabled"
            : canEnable ? "wechat_pair.enable_hint" : "wechat_pair.offline_hint")}
        </p>
      )}
      {phase && !error && (
        <p className="text-sm" role="status">
          {t(cancelling ? "wechat_pair.cancelling"
            : reconnecting ? "wechat_pair.reconnecting" : "wechat_pair.status." + phase)}
        </p>
      )}
      {error && <p className="text-sm text-status-error" role="alert">{error}</p>}
      {(mayCancel || canResume) && (
        <div className="flex flex-wrap gap-2">
          {phase === "apply_failed" && (
            <Button onClick={() => void run("retry")}>{t("wechat_pair.retry_apply")}</Button>
          )}
          {canResume && (
            <>
              <Button onClick={() => void run("check")}>{t("wechat_pair.check_status")}</Button>
              {(phase === "enabling" || offline) && <ReloadDaemonButton onReloaded={() => void run("check")} />}
            </>
          )}
          {mayCancel && <Button variant="ghost" onClick={cancel}>{t("common.cancel")}</Button>}
        </div>
      )}
    </Card>
  );
}
