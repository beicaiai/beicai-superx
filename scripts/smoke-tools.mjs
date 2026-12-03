#!/usr/bin/env node
// 工具全链冒烟：不只验注册，逐个真跑 execute()，看会不会崩、返回能不能序列化。
//
//   node scripts/smoke-tools.mjs                 用临时 DSH_HOME，不碰真实数据
//   node scripts/smoke-tools.mjs --keep          用当前 DSH_HOME（写真实库）
//   node scripts/smoke-tools.mjs --live-scan     额外跑一次本机端口扫描（慢）
//
// 退出码 0 = 16 个工具全部可调用；非 0 = 有工具报错（逐条打印）。

import { mkdtempSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const argv = new Set(process.argv.slice(2));
if (!argv.has("--keep")) {
  const home = mkdtempSync(join(tmpdir(), "beicai-smoke-"));
  process.env.DSH_HOME = home;
}

const { buildTools } = await import("../lib/tools.js");

const tools = new Map(buildTools().map((t) => [t.name, t]));
const results = [];

function pick(...names) {
  for (const n of names) if (tools.has(n)) return tools.get(n);
  throw new Error("工具缺失: " + names.join(" / "));
}

async function call(label, name, args) {
  const t = pick(name);
  const started = Date.now();
  try {
    if (typeof t.execute !== "function") throw new Error("没有 execute");
    const out = await t.execute(args || {});
    // 输出必须能序列化（宿主要把结果回给模型）
    const json = JSON.stringify(out);
    if (json === undefined) throw new Error("execute 返回值不可序列化");
    const bytes = Buffer.byteLength(json, "utf8");
    results.push({ label, name, ok: true, ms: Date.now() - started, bytes });
    console.log(`  ✓ ${label.padEnd(16)} ${name.padEnd(32)} ${String(Date.now() - started).padStart(4)}ms  ${bytes}B`);
    return out;
  } catch (e) {
    results.push({ label, name, ok: false, ms: Date.now() - started, error: String(e?.message || e) });
    console.log(`  ✗ ${label.padEnd(16)} ${name.padEnd(32)} ${e?.message || e}`);
    return null;
  }
}

console.log(`DSH_HOME = ${process.env.DSH_HOME || "(默认 ~/.dsh)"}\n`);

/* ── 渗透台全链 ── */
const ov = await call("总览", "beicai_superx_overview", {});

const open = await call("开任务", "beicai_superx_pentest_open", {
  target: "127.0.0.1",
  scope: "仅回环，smoke test",
  mode: "auto",
});
const engId = open?.engagementId;

if (engId) {
  await call("解析目标", "beicai_superx_pentest_run", { engagementId: engId, action: "dns" });
  await call("读状态", "beicai_superx_pentest_state", { engagementId: engId });
  await call("记资产", "beicai_superx_pentest_record", {
    engagementId: engId,
    type: "asset",
    kind: "port",
    value: "127.0.0.1:9",
    detail: "smoke",
  });
  await call("记发现", "beicai_superx_pentest_record", {
    engagementId: engId,
    type: "finding",
    title: "smoke finding",
    severity: "info",
    detail: "仅用于冒烟，不代表真实发现",
  });
  await call("推进阶段", "beicai_superx_pentest_advance", { engagementId: engId });
  await call("出报告", "beicai_superx_pentest_report", { engagementId: engId });

  if (argv.has("--live-scan")) {
    await call("本机扫描", "beicai_superx_pentest_run", {
      engagementId: engId,
      action: "port",
      target: "127.0.0.1",
      ports: "9,80,443,47100",
      timeoutMs: 1200,
    });
  }
} else {
  console.log("  ! 开任务失败，跳过渗透台后续链路");
}

/* ── 逆向台全链 ── */
const sample = [
  "C:\\Windows\\System32\\notepad.exe",
  "/bin/ls",
  join(process.cwd(), "index.js"),
].find((p) => existsSync(p));

const reOpen = await call("开逆向", "beicai_superx_re_open", {
  target: sample || "index.js",
  analyze: false,
});
const reId = reOpen?.reverseId || reOpen?.id;

if (reId) {
  await call("识别格式", "beicai_superx_re_analyze", { reverseId: reId, action: "format" });
  await call("读状态", "beicai_superx_re_state", { reverseId: reId });
  await call("记事实", "beicai_superx_re_fact", {
    reverseId: reId,
    kind: "format",
    title: "smoke fact",
    detail: "仅用于冒烟",
  });
  await call("出模板", "beicai_superx_re_template", { reverseId: reId, kind: "ida" });
  await call("推进阶段", "beicai_superx_re_advance", { reverseId: reId });
  await call("出报告", "beicai_superx_re_report", { reverseId: reId });
} else {
  console.log("  ! 开逆向失败，跳过逆向台后续链路");
}

/* ── 执行器 ── */
await call("执行命令", "beicai_superx_exec", { action: "run", command: "echo beicai-smoke" });

/* ── 收尾 ── */
try {
  const { closeDb } = await import("../lib/store.js");
  if (typeof closeDb === "function") closeDb();
} catch { /* ignore */ }

const bad = results.filter((r) => !r.ok);
console.log(`\n${results.length - bad.length}/${results.length} 工具可调用`);
if (bad.length) {
  console.log("失败明细：");
  for (const b of bad) console.log(`  - ${b.name}: ${b.error}`);
  process.exit(1);
}
console.log("SMOKE-TOOLS OK");
