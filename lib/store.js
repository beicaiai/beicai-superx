// 贝才控制台 · 存储层
//
// 一个 SQLite 文件管两张控制台的所有状态：
//   engagement    渗透任务（目标、阶段、状态、得分）
//   asset         资产（域名/IP/服务/端点/凭据/WebShell/隧道）
//   finding       发现（漏洞/事实/得分点）
//   event         活动流（两个台共用）
//   rev_target    逆向目标（文件、类型、阶段）
//   rev_fact      逆向产出（函数偏移、结构体、加密算法、协议字段、IOC）
//
// node:sqlite 是 Node 22.5+ 内置，DSH 的运行时是 24.x，直接能用，零依赖。

import { DatabaseSync } from "node:sqlite";
import { mkdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { homedir } from "node:os";
import { randomUUID } from "node:crypto";

/** $DSH_HOME 优先，退回 ~/.dsh。 */
export function dshHome() {
  const explicit = process.env.DSH_HOME;
  if (explicit && existsSync(explicit)) return explicit;
  return join(homedir(), ".dsh");
}

export function dataDir() {
  return join(dshHome(), "beicai-console");
}

function dbPath() {
  return join(dataDir(), "console.db");
}

const DDL = `
CREATE TABLE IF NOT EXISTS engagement (
  id          TEXT PRIMARY KEY,
  target      TEXT NOT NULL,
  scope       TEXT DEFAULT '',
  stage       TEXT DEFAULT 'recon',
  status      TEXT DEFAULT 'idle',
  mode        TEXT DEFAULT 'auto',
  max_agents  INTEGER DEFAULT 3,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset (
  id          TEXT PRIMARY KEY,
  eng_id      TEXT NOT NULL,
  kind        TEXT NOT NULL,
  value       TEXT NOT NULL,
  url         TEXT DEFAULT '',
  port        INTEGER DEFAULT 0,
  service     TEXT DEFAULT '',
  title       TEXT DEFAULT '',
  priority    TEXT DEFAULT 'normal',
  note        TEXT DEFAULT '',
  provenance  TEXT DEFAULT 'active',
  created_at  TEXT NOT NULL,
  UNIQUE(eng_id, kind, value, port)
);

CREATE TABLE IF NOT EXISTS finding (
  id          TEXT PRIMARY KEY,
  eng_id      TEXT NOT NULL,
  asset_id    TEXT DEFAULT '',
  kind        TEXT DEFAULT 'vuln',
  severity    TEXT DEFAULT 'info',
  title       TEXT NOT NULL,
  detail      TEXT DEFAULT '',
  evidence    TEXT DEFAULT '',
  tool        TEXT DEFAULT '',
  confidence  TEXT DEFAULT 'observed',
  points      INTEGER DEFAULT 0,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event (
  id          TEXT PRIMARY KEY,
  eng_id      TEXT DEFAULT '',
  kind        TEXT NOT NULL,
  role        TEXT DEFAULT '',
  text        TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rev_target (
  id          TEXT PRIMARY KEY,
  target      TEXT NOT NULL,
  path        TEXT DEFAULT '',
  plat        TEXT DEFAULT 'pe',
  arch        TEXT DEFAULT '',
  packing     TEXT DEFAULT '',
  phase       INTEGER DEFAULT 0,
  status      TEXT DEFAULT 'idle',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rev_fact (
  id          TEXT PRIMARY KEY,
  rev_id      TEXT NOT NULL,
  phase       INTEGER DEFAULT 0,
  kind        TEXT NOT NULL,
  title       TEXT NOT NULL,
  detail      TEXT DEFAULT '',
  evidence    TEXT DEFAULT '',
  confidence  TEXT DEFAULT 'observed',
  created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_asset_eng   ON asset(eng_id);
CREATE INDEX IF NOT EXISTS idx_finding_eng ON finding(eng_id);
CREATE INDEX IF NOT EXISTS idx_event_eng   ON event(eng_id);
CREATE INDEX IF NOT EXISTS idx_revfact_rev ON rev_fact(rev_id);
`;

let _db = null;

/** 懒开库。开失败抛出来，让路由层给前端报错，别静默。 */
export function db() {
  if (_db) return _db;
  const dir = dataDir();
  mkdirSync(dir, { recursive: true });
  const conn = new DatabaseSync(dbPath());
  conn.exec("PRAGMA journal_mode = WAL;");
  conn.exec("PRAGMA synchronous = NORMAL;");
  conn.exec(DDL);
  _db = conn;
  return _db;
}

export function closeDb() {
  if (_db) {
    try { _db.close(); } catch { /* 关不掉就算了，进程退出会回收 */ }
    _db = null;
  }
}

export function uid(prefix = "id") {
  return `${prefix}_${Date.now().toString(36)}_${randomUUID().slice(0, 8)}`;
}

export function now() {
  return new Date().toISOString();
}

/* ────────────────────────── 渗透台 ────────────────────────── */

const ENG_STAGES = ["recon", "assess", "vuln", "exploit", "internal", "done"];

export function listEngagements() {
  return db().prepare("SELECT * FROM engagement ORDER BY created_at DESC").all();
}

export function getEngagement(id) {
  return db().prepare("SELECT * FROM engagement WHERE id = ?").get(String(id)) || null;
}

export function createEngagement({ target, scope = "", mode = "auto", maxAgents = 3 }) {
  const id = uid("eng");
  const t = now();
  db().prepare(
    `INSERT INTO engagement (id, target, scope, stage, status, mode, max_agents, created_at, updated_at)
     VALUES (?, ?, ?, 'recon', 'idle', ?, ?, ?, ?)`,
  ).run(id, String(target), String(scope), String(mode), Number(maxAgents) || 3, t, t);
  addEvent({ engId: id, kind: "engagement_create", text: `新建任务 ${target}` });
  return getEngagement(id);
}

export function updateEngagement(id, patch = {}) {
  const cur = getEngagement(id);
  if (!cur) return null;
  const next = {
    target: cur.target,
    scope: cur.scope,
    stage: patch.stage ?? cur.stage,
    status: patch.status ?? cur.status,
    mode: patch.mode ?? cur.mode,
    max_agents: patch.maxAgents ?? cur.max_agents,
  };
  db().prepare(
    `UPDATE engagement SET target = ?, scope = ?, stage = ?, status = ?, mode = ?, max_agents = ?, updated_at = ?
     WHERE id = ?`,
  ).run(next.target, next.scope, next.stage, next.status, next.mode, next.max_agents, now(), String(id));
  return getEngagement(id);
}

export function deleteEngagement(id) {
  const conn = db();
  conn.prepare("DELETE FROM finding WHERE eng_id = ?").run(String(id));
  conn.prepare("DELETE FROM asset WHERE eng_id = ?").run(String(id));
  conn.prepare("DELETE FROM event WHERE eng_id = ?").run(String(id));
  conn.prepare("DELETE FROM engagement WHERE id = ?").run(String(id));
  return true;
}

export function nextStage(stage) {
  const i = ENG_STAGES.indexOf(String(stage));
  if (i < 0 || i === ENG_STAGES.length - 1) return stage;
  return ENG_STAGES[i + 1];
}

export { ENG_STAGES };

/* ────────────────────────── 资产 ────────────────────────── */

const ASSET_KINDS = ["domain", "ip", "url", "service", "endpoint", "cred", "webshell", "tunnel", "host", "netblock", "port", "cert", "path", "other"];

export function addAsset({ engId, kind, value, url = "", port = 0, service = "", title = "", priority = "normal", note = "", provenance = "active" }) {
  if (!ASSET_KINDS.includes(String(kind))) throw new Error(`asset kind 不在白名单：${kind}`);
  const id = uid("ast");
  db().prepare(
    `INSERT INTO asset (id, eng_id, kind, value, url, port, service, title, priority, note, provenance, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(eng_id, kind, value, port) DO UPDATE SET
       url = excluded.url, service = excluded.service, title = excluded.title,
       priority = excluded.priority, note = excluded.note
     RETURNING *`,
  ).run(id, String(engId), String(kind), String(value), String(url), Number(port) || 0,
    String(service), String(title), String(priority), String(note), String(provenance), now());
  const row = db().prepare(
    "SELECT * FROM asset WHERE eng_id = ? AND kind = ? AND value = ? AND port = ?",
  ).get(String(engId), String(kind), String(value), Number(port) || 0);
  addEvent({ engId, kind: "asset_add", text: `${kind} ${value}${port ? ":" + port : ""}` });
  return row;
}

export function listAssets(engId) {
  return db().prepare("SELECT * FROM asset WHERE eng_id = ? ORDER BY created_at DESC").all(String(engId));
}

export function deleteAsset(id) {
  db().prepare("DELETE FROM asset WHERE id = ?").run(String(id));
  return true;
}

/* ────────────────────────── 发现 ────────────────────────── */

const SEVERITIES = ["info", "low", "medium", "high", "critical", "score"];
const CONFIDENCE = ["observed", "derived", "claimed", "inferred"];

/** 严重度 → 默认得分。渗透台的分数就是这张表算出来的。 */
export const SEVERITY_POINTS = { info: 0, low: 2, medium: 5, high: 10, critical: 20, score: 15 };

export function addFinding({ engId, assetId = "", kind = "vuln", severity = "info", title, detail = "", evidence = "", tool = "", confidence = "observed", points }) {
  const sev = SEVERITIES.includes(String(severity)) ? String(severity) : "info";
  const conf = CONFIDENCE.includes(String(confidence)) ? String(confidence) : "observed";
  const pts = Number.isFinite(Number(points)) ? Number(points) : (SEVERITY_POINTS[sev] ?? 0);
  const id = uid("fnd");
  db().prepare(
    `INSERT INTO finding (id, eng_id, asset_id, kind, severity, title, detail, evidence, tool, confidence, points, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(id, String(engId), String(assetId), String(kind), sev, String(title), String(detail),
    String(evidence), String(tool), conf, pts, now());
  addEvent({ engId, kind: "finding_add", text: `[${sev}] ${title}` });
  return db().prepare("SELECT * FROM finding WHERE id = ?").get(id);
}

export function listFindings(engId) {
  return db().prepare("SELECT * FROM finding WHERE eng_id = ? ORDER BY created_at DESC").all(String(engId));
}

export function deleteFinding(id) {
  db().prepare("DELETE FROM finding WHERE id = ?").run(String(id));
  return true;
}

export function scoreOf(engId) {
  const rows = db().prepare("SELECT severity, points, confidence FROM finding WHERE eng_id = ?").all(String(engId));
  const points = rows.reduce((n, r) => n + (Number(r.points) || 0), 0);
  const unverified = rows.filter((r) => r.confidence === "claimed" || r.confidence === "inferred").length;
  const bySeverity = {};
  for (const r of rows) bySeverity[r.severity] = (bySeverity[r.severity] || 0) + 1;
  return { points, max: 100, findings: rows.length, unverified, bySeverity };
}

/* ────────────────────────── 事件流 ────────────────────────── */

export function addEvent({ engId = "", kind, role = "", text }) {
  const id = uid("ev");
  db().prepare(
    "INSERT INTO event (id, eng_id, kind, role, text, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(id, String(engId), String(kind), String(role), String(text), now());
  return id;
}

export function listEvents(limit = 200, engId = "") {
  const lim = Math.min(Math.max(Number(limit) || 200, 1), 2000);
  if (engId) {
    return db().prepare("SELECT * FROM event WHERE eng_id = ? ORDER BY created_at DESC LIMIT ?").all(String(engId), lim);
  }
  return db().prepare("SELECT * FROM event ORDER BY created_at DESC LIMIT ?").all(lim);
}

/* ────────────────────────── 逆向台 ────────────────────────── */

export const RE_PHASES = [
  { n: 0, key: "identify", name: "目标识别", output: "文件类型 / 架构 / 加壳 / 入口 / 导入表" },
  { n: 1, key: "static", name: "静态初筛", output: "字符串表 / 可疑函数 XREF / 调用图" },
  { n: 2, key: "decompile", name: "反编译与符号还原", output: "关键函数伪代码 / 结构体 / 类型" },
  { n: 3, key: "dynamic", name: "动态验证", output: "运行时参数 / 返回值 / 内存布局" },
  { n: 4, key: "protocol", name: "数据流与协议还原", output: "明文 / 字段结构 / 加密算法" },
  { n: 5, key: "report", name: "报告与复现", output: "目标分析卡 / 复现脚本 / 补丁或 hook" },
];

export function listRevTargets() {
  return db().prepare("SELECT * FROM rev_target ORDER BY created_at DESC").all();
}

export function getRevTarget(id) {
  return db().prepare("SELECT * FROM rev_target WHERE id = ?").get(String(id)) || null;
}

export function createRevTarget({ target, path = "", plat = "pe", arch = "" }) {
  const id = uid("rev");
  const t = now();
  db().prepare(
    `INSERT INTO rev_target (id, target, path, plat, arch, packing, phase, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, '', 0, 'idle', ?, ?)`,
  ).run(id, String(target), String(path), String(plat), String(arch), t, t);
  addEvent({ kind: "rev_create", text: `逆向目标 ${target}` });
  return getRevTarget(id);
}

export function updateRevTarget(id, patch = {}) {
  const cur = getRevTarget(id);
  if (!cur) return null;
  db().prepare(
    `UPDATE rev_target SET target = ?, path = ?, plat = ?, arch = ?, packing = ?, phase = ?, status = ?, updated_at = ?
     WHERE id = ?`,
  ).run(
    patch.target ?? cur.target,
    patch.path ?? cur.path,
    patch.plat ?? cur.plat,
    patch.arch ?? cur.arch,
    patch.packing ?? cur.packing,
    Number.isFinite(Number(patch.phase)) ? Number(patch.phase) : cur.phase,
    patch.status ?? cur.status,
    now(),
    String(id),
  );
  return getRevTarget(id);
}

export function deleteRevTarget(id) {
  const conn = db();
  conn.prepare("DELETE FROM rev_fact WHERE rev_id = ?").run(String(id));
  conn.prepare("DELETE FROM rev_target WHERE id = ?").run(String(id));
  return true;
}

export function addRevFact({ revId, phase = 0, kind, title, detail = "", evidence = "", confidence = "observed" }) {
  const id = uid("rf");
  const conf = CONFIDENCE.includes(String(confidence)) ? String(confidence) : "observed";
  db().prepare(
    `INSERT INTO rev_fact (id, rev_id, phase, kind, title, detail, evidence, confidence, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(id, String(revId), Number(phase) || 0, String(kind), String(title), String(detail),
    String(evidence), conf, now());
  addEvent({ kind: "rev_fact", text: `P${phase} ${kind} ${title}` });
  return db().prepare("SELECT * FROM rev_fact WHERE id = ?").get(id);
}

export function listRevFacts(revId) {
  return db().prepare("SELECT * FROM rev_fact WHERE rev_id = ? ORDER BY created_at DESC").all(String(revId));
}

export function deleteRevFact(id) {
  db().prepare("DELETE FROM rev_fact WHERE id = ?").run(String(id));
  return true;
}

/* ────────────────────────── 汇总 ────────────────────────── */

/** 前端首屏一次拉全。数据量小，省得开十个接口。 */
export function snapshot() {
  const engagements = listEngagements().map((e) => ({
    ...e,
    score: scoreOf(e.id),
    assetCount: db().prepare("SELECT COUNT(*) AS n FROM asset WHERE eng_id = ?").get(e.id)?.n ?? 0,
    findingCount: db().prepare("SELECT COUNT(*) AS n FROM finding WHERE eng_id = ?").get(e.id)?.n ?? 0,
  }));
  const revTargets = listRevTargets().map((r) => ({
    ...r,
    factCount: db().prepare("SELECT COUNT(*) AS n FROM rev_fact WHERE rev_id = ?").get(r.id)?.n ?? 0,
  }));
  return {
    ok: true,
    engagements,
    reverse: revTargets,
    events: listEvents(120),
    rePhases: RE_PHASES,
  };
}

export function engagementDetail(id) {
  const e = getEngagement(id);
  if (!e) return null;
  return {
    ...e,
    score: scoreOf(id),
    assets: listAssets(id),
    findings: listFindings(id),
    events: listEvents(200, id),
  };
}

export function revDetail(id) {
  const r = getRevTarget(id);
  if (!r) return null;
  return { ...r, facts: listRevFacts(id), phases: RE_PHASES };
}
