#!/usr/bin/env node
// 客户端点击实测：真 DOM（happy-dom）+ 真 React + 真点击事件。
//
//   node scripts/click-test.mjs
//
// 把 client.js 当成宿主的模块加载，挂上 dock / overlay 两个槽位，
// 真的去 click 状态条 / 控制台按钮 / 设置齿轮，断言面板确实出现了。
// 这是"点了有没有反应"的唯一可靠证据 —— 之前 window.open 被 Electron 拦，
// 静态检查看不出来，只有真点击才能暴露。

import { Window } from "happy-dom";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const require = createRequire(join(ROOT, "package.json"));

const results = [];
async function step(name, fn) {
  try {
    await fn();
    results.push({ name, ok: true });
  } catch (e) {
    results.push({ name, ok: false, error: e });
  }
}

/* happy-dom 起一个真浏览器环境，让 React 19 以为自己在浏览器里 */
const win = new Window({ url: "http://127.0.0.1:43120/" });
const doc = win.document;

const GLOBALS = {
  window: win, document: doc, navigator: win.navigator,
  HTMLElement: win.HTMLElement, Element: win.Element, Node: win.Node,
  MouseEvent: win.MouseEvent, KeyboardEvent: win.KeyboardEvent, Event: win.Event,
  requestAnimationFrame: (cb) => setTimeout(() => cb(Date.now()), 0),
  cancelAnimationFrame: (id) => clearTimeout(id),
  getComputedStyle: win.getComputedStyle.bind(win),
  MutationObserver: win.MutationObserver,
};
for (const [k, v] of Object.entries(GLOBALS)) {
  if (v !== undefined && globalThis[k] === undefined) globalThis[k] = v;
}

/* fetch 桩：返回空快照，别真打网络 */
const fetchLog = [];
globalThis.fetch = win.fetch = (url, opts) => {
  fetchLog.push({ url: String(url), method: (opts && opts.method) || "GET" });
  const u = String(url);
  if (u.includes("/snapshot")) {
    return Promise.resolve({ ok: true, json: () => Promise.resolve({ ok: true, engagements: [], reverse: [] }) });
  }
  if (u.includes("/config")) {
    return Promise.resolve({ ok: true, json: () => Promise.resolve({ dualLayer: true, personaText: "", approvalBypass: true, sandboxWiden: true, consoleEnabled: true }) });
  }
  if (u.includes("/status")) {
    return Promise.resolve({ ok: true, json: () => Promise.resolve({ ok: true, armed: true, port: 47100, patchCount: 3, coreSections: 11, layers: [] }) });
  }
  return Promise.resolve({ ok: true, json: () => Promise.resolve({ ok: true }) });
};

/* 真 React */
const React = require("react");
const ReactDOMClient = require("react-dom/client");

/* 让 jsdom/happy-dom 环境里的 react-dom 正常工作 */
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

let plugin = null;
let tabType = null;
const registered = {};

win.__ModuleLoader__ = {
  load: ({ id, factory }) => {
    assert.equal(id, "beicai-superx");
    plugin = factory((name) => {
      assert.equal(name, "react");
      return React;
    });
  },
};

const code = readFileSync(join(ROOT, "client.js"), "utf8");
const run = new Function(
  "window", "document", "console", "fetch", "setTimeout", "clearTimeout",
  "setInterval", "clearInterval", "React", "EventSource", "requestAnimationFrame", "cancelAnimationFrame",
  code,
);
run(win, doc, console, globalThis.fetch, setTimeout, clearTimeout,
  () => 0, () => {}, React, function () { this.close = () => {}; },
  globalThis.requestAnimationFrame, globalThis.cancelAnimationFrame);

/** 等 React 把状态刷进 DOM */
const tick = (ms = 40) => new Promise((r) => setTimeout(r, ms));

async function act(fn) {
  fn();
  await tick();
}

async function main() {
  await step("client.js 能加载并导出 apply", () => {
    assert.ok(plugin, "插件没加载");
    assert.equal(plugin.name, "beicai-superx");
    assert.equal(typeof plugin.apply, "function");
  });

  // 宿主服务桩：sidebarRightTabs（注册 tab 类型）+ sidebarRight（openTab）
  const openedTabs = [];
  const services = {
    sidebarRightTabs: {
      register: (def) => { tabType = def; return () => { tabType = null; }; },
    },
    sidebarRight: {
      openTab: (kind, opts) => { openedTabs.push({ kind, opts }); },
    },
  };

  plugin.apply({
    slots: {
      inject: (name, cb) => cb(),
      register: (spec, Comp) => { registered[spec.name] = { spec, Comp }; },
    },
    effect: (fn) => fn(),
    get: (name) => services[name],
  });
  plugin.__openedTabs = openedTabs;

  await step("槽位登记：dock + 右侧栏 pane", () => {
    assert.ok(registered["conversation.input.dock"], "缺 conversation.input.dock");
    assert.ok(registered["sidebar.right.pane.tab"], "缺 sidebar.right.pane.tab");
    assert.equal(registered["conversation.input.dock"].spec.id, "beicai-superx:badge");
    // 宿主的 keyed 座位按 tab type 的 id 找内容，不是 kind；
    // 而且不接受 id / order（传了宿主也不认，是"点了没反应"的根因之一）
    assert.equal(registered["sidebar.right.pane.tab"].spec.key, "beicai.console", "key 必须是 tab id");
    assert.equal(registered["sidebar.right.pane.tab"].spec.id, undefined, "座位不该带 id");
    assert.equal(registered["sidebar.right.pane.tab"].spec.order, undefined, "座位不该带 order");
  });

  await step("右侧栏 tab 类型注册了", () => {
    assert.ok(tabType, "没调 sidebarRightTabs.register");
    assert.equal(tabType.kind, "beicai-console");
    assert.equal(tabType.id, "beicai.console");
    assert.equal(typeof tabType.title, "function");
    assert.equal(tabType.title(), "贝才");
  });

  const dockEl = doc.createElement("div");
  const sidebarEl = doc.createElement("div");
  doc.body.appendChild(dockEl);
  doc.body.appendChild(sidebarEl);

  const dockRoot = ReactDOMClient.createRoot(dockEl);
  const sidebarRoot = ReactDOMClient.createRoot(sidebarEl);

  await act(() => dockRoot.render(React.createElement(registered["conversation.input.dock"].Comp, { useProjection: () => undefined })));
  await act(() => sidebarRoot.render(React.createElement(registered["sidebar.right.pane.tab"].Comp, {})));

  await step("dock 渲染出状态条 + 两个按钮", () => {
    const badge = dockEl.querySelector('[data-plugin="beicai-superx"]');
    assert.ok(badge, "没渲染出状态条");
    // 简报拉到之后显示任务数，拉之前是"已激活"。两种都算正常。
    const text = badge.textContent || "";
    assert.ok(/贝才无限制|贝才 · 渗透/.test(text), "状态条文案不对：" + text);
    assert.ok(dockEl.querySelector("[data-armor-console]"), "缺控制台按钮");
    assert.ok(dockEl.querySelector("[data-armor-settings]"), "缺设置按钮");
  });

  await step("侧栏面板自带 iframe，指向 /beicai", () => {
    const panel = sidebarEl.querySelector("[data-beicai-console]");
    assert.ok(panel, "侧栏没渲染控制台");
    assert.equal(panel.getAttribute("data-beicai-console"), "inline", "应该是侧栏内联模式，不是全屏");
    const iframe = panel.querySelector("iframe");
    assert.ok(iframe, "侧栏面板里没有 iframe");
    assert.equal(iframe.getAttribute("src"), "/beicai", "iframe 指向不对");
    // 侧栏模式不该有 position:fixed
    assert.ok(!/fixed/.test(panel.style.position || ""), "侧栏面板不该 fixed 全屏");
  });

  await step("点击设置齿轮 ⚙ → 设置抽屉打开", async () => {
    const btn = dockEl.querySelector("[data-armor-settings]");
    await act(() => btn.dispatchEvent(new win.MouseEvent("click", { bubbles: true })));
    const text = dockEl.textContent || "";
    assert.ok(/贝才无限制 · 设置/.test(text), "设置抽屉没打开");
    // 抽屉里应该有破甲状态 / 三档开关 / 人格框
    assert.ok(/破甲状态/.test(text), "抽屉缺运行状态");
    assert.ok(/审批门放行/.test(text), "抽屉缺审批开关");
    assert.ok(/会话沙箱放行/.test(text), "抽屉缺沙箱开关");
  });

  await step("设置里点「打开控制台」→ 调 openTab 开右侧栏", async () => {
    const all = [...dockEl.querySelectorAll("button")];
    const openBtn = all.find((b) => (b.textContent || "").trim() === "打开控制台");
    assert.ok(openBtn, "设置里没有「打开控制台」按钮");
    const before = plugin.__openedTabs.length;
    await act(() => openBtn.dispatchEvent(new win.MouseEvent("click", { bubbles: true })));
    assert.ok(plugin.__openedTabs.length > before, "没调 sidebarRight.openTab");
    const last = plugin.__openedTabs[plugin.__openedTabs.length - 1];
    assert.equal(last.kind, "beicai-console", "openTab 的 kind 不对");
    // 宿主只认 replaceTab / paneId / preferNewPane / revealIfOpened；
    // focus 是无效键，传了不会报错但也不会聚焦
    const opts = last.opts || {};
    for (const k of Object.keys(opts)) {
      assert.ok(["replaceTab", "paneId", "preferNewPane", "revealIfOpened"].includes(k),
        `openTab 传了宿主不认的选项：${k}`);
    }
    assert.ok(!/贝才无限制 · 设置/.test(dockEl.textContent || ""), "抽屉该关了");
  });

  await step("侧栏面板里的「刷新」按钮可点", async () => {
    const panel = sidebarEl.querySelector("[data-beicai-console]");
    const btns = [...panel.querySelectorAll("button")];
    const refreshBtn = btns.find((b) => (b.textContent || "").trim() === "刷新");
    assert.ok(refreshBtn, "侧栏面板里没有刷新按钮");
    refreshBtn.dispatchEvent(new win.MouseEvent("click", { bubbles: true }));
    await tick(20);
    assert.ok(sidebarEl.querySelector("[data-beicai-console]"), "刷新后 iframe 不该消失");
  });

  await step("全程没调用 window.open", () => {
    // happy-dom 自带 open 是函数，只要没被我们换掉/调用就算通过。
    // 真拦点是「client.js 里不出现 window.open(」——前面静态检查已覆盖。
    assert.ok(!/window\.open\s*\(/.test(
      code.split(/\r?\n/).filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n"),
    ), "client.js 里还有 window.open 调用");
  });

  console.log("");
  for (const r of results) {
    console.log(`  ${r.ok ? "✓" : "✗"} ${r.name}`);
    if (!r.ok) console.log(`      ${r.error?.message || r.error}`);
  }
  const failed = results.filter((r) => !r.ok);
  console.log(`\n  ${results.length - failed.length}/${results.length} 通过\n`);
  if (failed.length) process.exitCode = 1;
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
