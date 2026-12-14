import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import React, { createElement } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";

const timers: (() => void)[] = [];
const fakeWindow = Object.assign(new EventTarget(), {
  setInterval, clearInterval,
  location: { protocol: "http:", hostname: "localhost", port: "42617", pathname: "/" },
  setTimeout: (callback: () => void) => timers.push(callback),
});
const fakeDocument = Object.assign(new EventTarget(), { hidden: false });
Object.assign(globalThis, { window: fakeWindow, document: fakeDocument, React, IS_REACT_ACT_ENVIRONMENT: true });

const { default: WeChatPairingForm } = await import("./WeChatPairingForm.tsx");
const { Badge, Button } = await import("../ui/index.ts");
const { t } = await import("../../lib/i18n.ts");

function button(view: ReactTestInstance, key: string) {
  return view.find((node) => node.type === "button" && node.props.children === t("wechat_pair." + key));
}

async function poll() {
  const tick = timers.shift();
  assert.ok(tick);
  await act(async () => tick());
}

async function renderForm(context: TestContext, onReady: () => void = () => {}, alias = "office") {
  let renderer!: ReactTestRenderer;
  await act(async () => {
    renderer = create(createElement(WeChatPairingForm, { alias, onReady }));
  });
  context.after(async () => {
    await act(async () => renderer.unmount());
    timers.length = 0;
  });
  return renderer;
}

test("a build without QR support explains why the WeChat tab has no connection controls", async (context) => {
  context.mock.method(globalThis, "fetch", async () => new Response(null, { status: 404 }));
  const view = (await renderForm(context)).root;
  assert.equal(view.findByProps({ role: "alert" }).props.children, t("wechat_pair.unsupported"));
  assert.equal(view.findAllByType("button").length, 0);
});

test("a CLI login refreshes without a write and can replace its fallback route", async (context) => {
  let linked = false;
  let owner: string | null = null;
  const writes: unknown[] = [];
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      writes.push([new URL(String(input), "http://localhost").pathname, JSON.parse(String(init.body))]);
      return Response.json({}, { status: 409 });
    }
    return Response.json({ available: true, agents: ["main", "work"], owner, linked, enabled: linked,
      online: linked, fallback_owner: linked && !owner ? "main" : null });
  });
  const view = (await renderForm(context)).root;
  assert.equal(view.findByType("button").props.children, t("wechat_pair.connect"));
  linked = true;
  await act(async () => { fakeWindow.dispatchEvent(new Event("focus")); });
  assert.deepEqual(writes, []);
  assert.ok(view.findAllByType("span").some((span) => span.children.includes("main")));
  await act(async () => view.findByType("select").props.onChange({ target: { value: "work" } }));
  await act(async () => button(view, "assign").props.onClick());
  assert.deepEqual(writes, [["/api/channels/wechat/assign", { alias: "office", agent: "work" }]]);
  assert.equal(view.findByProps({ role: "alert" }).props.children, t("wechat_pair.assign_failed"));
  owner = "work";
  await act(async () => { fakeWindow.dispatchEvent(new Event("focus")); });
  assert.equal(view.findAllByProps({ role: "alert" }).length, 0);
  assert.equal(view.findAllByType("select").length, 0);
  assert.equal(writes.length, 1);
});

for (const online of [true, false]) {
  test(`a linked account shows its agent and confirmed online state (${online}) without starting pairing`, async (context) => {
    const requests: string[] = [];
    context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "http://localhost:42617");
      requests.push(`${init?.method ?? "GET"} ${url.pathname}${url.search}`);
      return Response.json({ available: true, agents: ["main", "work"], owner: "work", linked: true, enabled: true, online });
    });
    const view = (await renderForm(context)).root;
    assert.deepEqual(requests, ["GET /api/channels/wechat/pair?alias=office"]);
    assert.equal(view.findAllByType("select").length, 0);
    assert.ok(view.findAllByType("span").some((span) => span.children.includes("work")));
    assert.ok(view.findAllByType("span").some((span) =>
      span.children.includes(t(online ? "wechat_pair.online" : "wechat_pair.offline"))));
    assert.equal(view.findByType(Badge).props.tone, online ? "ok" : "warn");
    fakeDocument.hidden = true;
    await act(async () => { fakeDocument.dispatchEvent(new Event("visibilitychange")); });
    fakeDocument.hidden = false;
    assert.equal(requests.length, 1);
    await act(async () => { fakeDocument.dispatchEvent(new Event("visibilitychange")); });
    assert.deepEqual(requests, Array(2).fill("GET /api/channels/wechat/pair?alias=office"));
    assert.equal(view.findByType("button").props.children, t("wechat_pair.reconnect"));
  });
}

test("pair before creating any agent, then assign the saved login without another scan", async (context) => {
  const writes: unknown[] = [];
  let linked = false;
  let owner: string | null = null;
  let agents: string[] = [];
  let refreshes = 0;
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const { pathname } = new URL(String(input), "http://localhost:42617");
    if (init?.method === "POST") {
      writes.push([pathname, JSON.parse(String(init.body))]);
      if (pathname === "/api/channels/wechat/assign") {
        owner = "support";
        throw new TypeError("Failed to fetch");
      }
      return Response.json({ id: "new-session" });
    }
    if (pathname.endsWith("/new-session")) {
      linked = true;
      return Response.json({ status: "linked" });
    }
    return Response.json({ available: true, agents, owner, linked, enabled: !!owner, online: !!owner });
  });
  let renderer = await renderForm(context, () => refreshes++);
  assert.equal(renderer.root.findByType("button").props.children, t("wechat_pair.connect"));
  assert.equal(renderer.root.findAllByType("select").length, 0);
  await act(async () => renderer.root.findByType("button").props.onClick());
  assert.deepEqual(writes, [["/api/channels/wechat/pair", { alias: "office" }]]);
  const badge = renderer.root.findByType(Badge);
  assert.equal(badge.props.tone, "ok");
  assert.ok(badge.findByType("span").children.includes(t("wechat_pair.linked")));
  const reconnect = renderer.root.findByType(Button);
  assert.equal(reconnect.props.children, t("wechat_pair.reconnect"));
  assert.equal(reconnect.props.variant, "ghost");
  assert.equal(reconnect.props.size, "sm");
  assert.ok(renderer.root.findAllByType("p").some((p) => p.children.includes(t("wechat_pair.create_agent"))));
  assert.equal(refreshes, 1);
  await act(async () => renderer.unmount());
  agents = ["support"];
  renderer = await renderForm(context, () => refreshes++);
  const assign = () => button(renderer.root, "assign");
  assert.equal(assign().props.disabled, true);
  await act(async () => renderer.root.findByType("select").props.onChange({ target: { value: "support" } }));
  await act(async () => assign().props.onClick());
  assert.deepEqual(writes, [
    ["/api/channels/wechat/pair", { alias: "office" }],
    ["/api/channels/wechat/assign", { alias: "office", agent: "support" }],
  ]);
  assert.equal(refreshes, 2);
  assert.equal(renderer.root.findAllByProps({ role: "alert" }).length, 0);
  assert.equal(renderer.root.findByProps({ role: "status" }).props.children, t("wechat_pair.status.ready"));
});

test("legacy routes allow scanning now and assigning once the other channels have owners", async (context) => {
  let legacy = ["telegram.work"];
  let linked = false;
  let submitted: unknown;
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      submitted = JSON.parse(String(init.body));
      return Response.json({ id: "session" });
    }
    if (String(input).includes("/session")) {
      linked = true;
      return Response.json({ status: "linked" });
    }
    return Response.json({ available: true, agents: ["support"], legacy_channels: legacy, linked, owner: null });
  });
  const renderer = await renderForm(context);
  assert.equal(renderer.root.findAllByType("select").length, 0);
  await act(async () => renderer.root.findByType("button").props.onClick());
  assert.deepEqual(submitted, { alias: "office" });
  assert.ok(linked);
  assert.ok(renderer.root.findAllByType("span").some((s) => s.children.includes("telegram.work")));
  assert.equal(renderer.root.findAllByType("select").length, 0);
  legacy = [];
  await act(async () => { fakeWindow.dispatchEvent(new Event("focus")); });
  assert.equal(renderer.root.findAllByType("select").length, 1);
  assert.ok(renderer.root.findAllByType("button").some((b) => b.props.children === t("wechat_pair.assign")));
});

test("a new connection uses the current alias and chosen agent, and cancellation removes the QR", async (context) => {
  let submitted: unknown;
  let cancelled = false;
  context.mock.method(globalThis, "fetch", async (_input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      submitted = JSON.parse(String(init.body));
      return Response.json({ id: "qr-session" });
    }
    if (init?.method === "DELETE") {
      cancelled = true;
      return new Response(null, { status: 204 });
    }
    if (submitted) return Response.json({ status: "qr", modules: ["000", "010", "000"] });
    return Response.json({ available: true, agents: ["main", "work"], owner: null, linked: false, online: false });
  });
  const view = (await renderForm(context)).root;
  assert.ok(!view.findByType("button").props.disabled);
  assert.equal(view.findByType("select").props.value, "");
  await act(async () => view.findByType("select").props.onChange({ target: { value: "work" } }));
  await act(async () => view.findByType("button").props.onClick());
  assert.deepEqual(submitted, { alias: "office", agent: "work" });
  assert.equal(view.findByType("canvas").props["aria-label"], t("wechat_pair.qr_label"));
  await act(async () => view.findByType("button").props.onClick());
  assert.equal(cancelled, true);
  assert.equal(view.findAllByType("canvas").length, 0);
  assert.equal(view.findByType("button").props.children, t("wechat_pair.connect"));
});

for (const outcome of ["applying", "linked", "offline", "reloaded"]) {
  test(`cancellation reports the server outcome when the request races ${outcome}`, async (context) => {
    let deleting = false;
    const assigned = outcome === "linked";
    let ready = 0;
    context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST") return Response.json({ id: "cancel-session" });
      if (init?.method === "DELETE") {
        deleting = true;
        if (outcome === "offline") throw new TypeError("Failed to fetch");
        if (outcome === "linked") return Response.json({ status: "linked" });
        return Response.json({ error: "commit" }, { status: outcome === "reloaded" ? 404 : 409 });
      }
      if (String(input).includes("/cancel-session")) {
        return Response.json({ status: deleting ? "linked" : "scanned" });
      }
      return Response.json({
        available: true, agents: assigned ? ["work"] : [], owner: deleting && assigned ? "work" : null,
        linked: deleting, enabled: deleting && assigned, online: deleting && assigned,
      });
    });
    const view = (await renderForm(context, () => ready++)).root;
    if (assigned) await act(async () => view.findByType("select").props.onChange({ target: { value: "work" } }));
    await act(async () => view.findByType("button").props.onClick());
    await act(async () => view.findByType("button").props.onClick());
    assert.ok(deleting);
    if (assigned) {
      assert.equal(view.findAllByType("select").length, 0);
      assert.equal(view.findByProps({ role: "status" }).props.children, t("wechat_pair.status.ready"));
    } else {
      assert.equal(view.findAllByProps({ role: "status" }).length, 0);
    }
    if (outcome === "offline") {
      assert.equal(ready, 0);
      assert.equal(view.findByProps({ role: "alert" }).props.children, t("wechat_pair.cancel_unknown"));
      await act(async () => button(view, "check_status").props.onClick());
    }
    assert.equal(ready, 1);
    assert.equal(view.findByType("button").props.children, t("wechat_pair.reconnect"));
  });
}

test("cancel before POST returns waits for the server and never renders a late QR", async (context) => {
  let finish!: (response: Response) => void;
  const start = new Promise<Response>((resolve) => { finish = resolve; });
  let deletes = 0;
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") return start;
    if (init?.method === "DELETE") {
      assert.ok(String(input).endsWith("/late"));
      deletes++;
      return Response.json({ status: "cancelled" });
    }
    return Response.json({ available: true, agents: [], owner: null, linked: false, online: false });
  });
  const view = (await renderForm(context)).root;
  await act(async () => view.findByType("button").props.onClick());
  await act(async () => view.findByType("button").props.onClick());
  assert.equal(view.findByProps({ role: "status" }).props.children, t("wechat_pair.cancelling"));
  await act(async () => finish(Response.json({ id: "late" })));
  assert.equal(deletes, 1);
  assert.equal(view.findAllByType("canvas").length, 0);
  assert.equal(view.findByProps({ role: "status" }).props.children, t("wechat_pair.status.cancelled"));
});

test("a rejected login updates the idle card and legacy grant removal requires opt-in", async (context) => {
  let expired = false;
  let submitted: unknown;
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      submitted = JSON.parse(String(init.body));
      return Response.json({ id: "renew" });
    }
    if (String(input).includes("/renew")) {
      expired = false;
      return Response.json({ status: "ready" });
    }
    return Response.json({ available: true, agents: ["work"], owner: "work", linked: !expired,
      online: !expired, expired, enabled: true, can_revoke_previous: true });
  });
  const view = (await renderForm(context)).root;
  expired = true;
  await act(async () => { fakeWindow.dispatchEvent(new Event("focus")); });
  assert.equal(view.findByType(Badge).props.tone, "warn");
  assert.ok(view.findAllByType("span").some((s) => s.children.includes(t("wechat_pair.login_expired"))));
  const checkbox = view.findByType("input");
  assert.equal(checkbox.props.checked, false);
  await act(async () => checkbox.props.onChange({ target: { checked: true } }));
  await act(async () => view.findByType("button").props.onClick());
  assert.deepEqual(submitted, { alias: "office", revoke_previous: true });
  assert.equal(view.findByType(Badge).props.tone, "ok");
});

test("a saved WeChat account assigned in Quickstart can be enabled without a new QR", async (context) => {
  let enabled = false;
  const writes: unknown[] = [];
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      writes.push([new URL(String(input), "http://localhost").pathname, JSON.parse(String(init.body))]);
      enabled = true;
      return Response.json({ status: "enabling" });
    }
    return Response.json({ available: true, agents: ["support"], owner: "support", linked: true, enabled, online: enabled });
  });
  const view = (await renderForm(context)).root;
  assert.equal(view.findAllByType("select").length, 0);
  await act(async () => button(view, "enable").props.onClick());
  assert.deepEqual(writes, [["/api/channels/wechat/assign", { alias: "office", agent: "support" }]]);
  assert.equal(view.findByProps({ role: "status" }).props.children, t("wechat_pair.status.ready"));
});

test("a confirmed scan survives a gateway reload and a slow listener returns to idle refresh", async (context) => {
  let starts = 0;
  let activations = 0;
  let online = false;
  let now = Date.now();
  context.mock.method(Date, "now", () => now);
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const { pathname } = new URL(String(input), "http://localhost");
    if (pathname.endsWith("/session/activate")) {
      activations++;
      if (activations === 1) throw new TypeError("gateway restarting");
      return Response.json({ status: "applying" });
    }
    if (pathname.endsWith("/session")) {
      return Response.json({ status: activations < 2 ? "confirmed" : "enabling" });
    }
    if (init?.method === "POST") {
      starts++;
      return Response.json({ id: "session" });
    }
    return Response.json({ available: true, agents: ["work"], owner: "work", linked: activations >= 2, enabled: true, online });
  });
  const view = (await renderForm(context)).root;
  await act(async () => view.findByType("button").props.onClick());
  await poll();
  await poll();
  now += 91_000;
  await poll();
  assert.equal(view.findByType(Badge).props.tone, "warn");
  assert.ok(view.findAllByType("button").some((b) => b.props.children === t("wechat_pair.reconnect")));
  online = true;
  await act(async () => { fakeWindow.dispatchEvent(new Event("focus")); });
  assert.ok(view.findAllByType("span").some((s) => s.children.includes(t("wechat_pair.online"))));
  assert.equal(view.findByType("button").props.children, t("wechat_pair.reconnect"));
  assert.equal(starts, 1);
  assert.equal(activations, 2);
});

for (const reason of ["config_changed", "agent_unavailable", "sender_denied", "grant_conflict", "permission_denied"]) {
  test(`a rejected scan explains ${reason} and never offers to resave it`, async (context) => {
    let starts = 0;
    context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST") {
        starts++;
        return Response.json({ id: "scan" });
      }
      if (String(input).includes("/pair/scan")) return Response.json({ status: "rejected", reason });
      return Response.json({ available: true, agents: starts ? [] : ["gone"], linked: false });
    });
    const view = (await renderForm(context)).root;
    await act(async () => view.findByType("button").props.onClick());
    assert.equal(view.findByProps({ role: "alert" }).props.children, t("wechat_pair.rejected." + reason));
    assert.equal(view.findByType("button").props.children, t("wechat_pair.connect"));
    assert.equal(view.findAllByType("select").length, 0);
    assert.equal(starts, 1);
  });
}

test("retrying a save reuses the confirmed credential and never starts a second scan", async (context) => {
  const writes: string[] = [];
  let linked = false;
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const { pathname } = new URL(String(input), "http://localhost");
    if (init?.method === "POST") {
      writes.push(pathname);
      if (pathname.endsWith("/activate")) {
        linked = true;
        return Response.json({ status: "applying" });
      }
      return Response.json({ id: "save" });
    }
    if (pathname.endsWith("/save")) return Response.json({ status: linked ? "linked" : "apply_failed" });
    return Response.json({ available: true, agents: [], linked, enabled: false, online: false });
  });
  const view = (await renderForm(context)).root;
  await act(async () => view.findByType("button").props.onClick());
  await act(async () => button(view, "retry_apply").props.onClick());
  assert.deepEqual(writes, ["/api/channels/wechat/pair", "/api/channels/wechat/pair/save/activate"]);
  assert.equal(view.findByType("button").props.children, t("wechat_pair.reconnect"));
});

test("a dropped request during activation resumes the same WeChat pairing", async (context) => {
  let starts = 0;
  let statusRequests = 0;
  let ready = 0;
  context.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const { pathname } = new URL(String(input), "http://localhost:42617");
    const pairing = "/api/channels/wechat/pair";
    if (pathname === pairing && init?.method === "POST") {
      starts += 1;
      return Response.json({ id: "current-session" });
    }
    if (pathname === pairing) {
      const online = statusRequests >= 3;
      return Response.json({ available: true, agents: ["preview"], owner: "preview", linked: online, enabled: true, online });
    }
    assert.equal(pathname, pairing + "/current-session");
    if (init?.method === "DELETE") return new Response(null, { status: 204 });
    statusRequests += 1;
    if (statusRequests === 1) return Response.json({ status: "applying" });
    if (statusRequests === 2) throw new TypeError("Failed to fetch");
    return Response.json({ status: "ready" });
  });

  const status = () => renderer.root.findByProps({ role: "status" }).props.children;
  const renderer = await renderForm(context, () => ready++, "default");
  assert.equal(renderer.root.findAllByType("select").length, 0);
  assert.equal(starts, 0);
  await act(async () => {
    renderer.root.findByType("button").props.onClick();
  });
  assert.equal(status(), t("wechat_pair.status.applying"));
  await poll();
  assert.equal(status(), t("wechat_pair.reconnecting"));
  assert.equal(renderer.root.findAllByProps({ role: "alert" }).length, 0);
  await poll();
  assert.equal(status(), t("wechat_pair.status.ready"));
  assert.equal(renderer.root.findByType("button").props.children, t("wechat_pair.reconnect"));
  assert.equal(ready, 1);
  assert.equal(starts, 1);
});
