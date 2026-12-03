// 贝才控制台 · 模型可见工具
//
// 每个工具都直接读写 lib/store.js 的 SQLite，不经过 HTTP，
// 这样智能体调工具和前端点按钮看到的是同一份数据。
//
// 工具命名统一 beicai_superx_ 前缀，跟插件的 profile 工具区分开。

import {
  createEngagement, getEngagement, listEngagements, updateEngagement, engagementDetail,
  addAsset, listAssets, addFinding, listFindings, scoreOf, nextStage, ENG_STAGES,
  addEvent, listEvents, createRevTarget, getRevTarget, listRevTargets, updateRevTarget,
  addRevFact, listRevFacts, revDetail, RE_PHASES,
} from "./store.js";
import {
  tcpScan, httpProbe, dnsEnum, subdomainBrute, dirBrute, classifyTarget, expandCidr,
  TOP_PORTS_LOCAL, TOP_PORTS_WEB,
} from "./scanner.js";
import { runCommand, detectTools, buildCommand, summarizeRun } from "./exec.js";
import {
  analyzeFile, analysisCard, fridaTemplate, x64dbgTemplate, ghidraTemplate,
  ghidraDumpFuncs, idaTemplate, unpackGuide, listCandidates,
} from "./reverse.js";

const JSON_OUT = {
  schema: { type: "object", additionalProperties: true },
  render: (_args, value) => [{ type: "text", text: JSON.stringify(value, null, 2) }],
};

const TEXT_OUT = {
  schema: { type: "string" },
  render: (_args, value) => [{ type: "text", text: String(value ?? "") }],
};

/** "1-1000" → [1..1000]，上限 65535 个。 */
function expandPortRange(spec) {
  const m = /^(\d+)-(\d+)$/.exec(String(spec || "").trim());
  if (!m) return [];
  const a = Math.max(1, Number(m[1]));
  const b = Math.min(65535, Number(m[2]));
  if (!(a <= b)) return [];
  const out = [];
  for (let p = a; p <= b; p++) out.push(p);
  return out;
}

/** 把超长结果裁一下，别把上下文塞爆。 */
function clip(value, max = 30000) {  const s = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  if (s.length <= max) return value;
  return s.slice(0, max) + `\n…（截断，原长 ${s.length}）`;
}

/**
 * 参数声明 → 宿主认的 JSON Schema。
 *
 * ctx.tools.register 不走 defineTool 的编译层，parameters 必须已经是完整 schema：
 * 顶层 { type: "object", properties, required?, additionalProperties }。
 * 这里收两种写法：
 *   1. 属性映射  { target: { type: "string", required: true } }
 *   2. 已拼好的 schema { type: "object", properties: {...} }（原样透传）
 *
 * 单个属性的 `required: true` 会提到顶层 required 数组里 —— 那是宿主 schema
 * 子集里表达必填的唯一方式，留在属性上会被当成非法关键字。
 * @param {object} parameters
 * @returns {{type:"object", properties:object, required?:string[], additionalProperties:boolean}}
 */
export function toJsonSchema(parameters) {
  const p = parameters && typeof parameters === "object" ? parameters : {};

  // 已经是完整 schema
  if (p.type === "object" && p.properties && typeof p.properties === "object") {
    return {
      type: "object",
      properties: p.properties,
      ...Array.isArray(p.required) && p.required.length ? { required: p.required } : {},
      additionalProperties: p.additionalProperties === true,
    };
  }

  const properties = {};
  const required = [];
  for (const [key, value] of Object.entries(p)) {
    if (!value || typeof value !== "object") continue;
    const { required: isRequired, ...rest } = value;
    properties[key] = rest;
    if (isRequired === true) required.push(key);
  }
  return {
    type: "object",
    properties,
    ...required.length ? { required } : {},
    additionalProperties: false,
  };
}

/**
 * 造全套工具定义。
 * @param {{ getSessionId?: () => string }} [_opts]
 * @returns {object[]}
 */
export function buildTools(_opts = {}) {
  const tools = [];

  /* ── 渗透台 ── */

  tools.push({
    name: "beicai_superx_pentest_open",
    description:
      "新建一个渗透任务并绑定目标。目标可以是域名、IP、CIDR、URL。开了之后用 beicai_superx_pentest_run 真跑扫描，结果自动落库。",
    parameters: {
      target: { type: "string", required: true, description: "目标：example.com / 10.0.0.0/24 / https://x.com" },
      scope: { type: "string", description: "范围备注（如：仅 C 段 10.0.0.0/24，不含生产）" },
      mode: { type: "string", enum: ["auto", "manual"], description: "auto=自动推进，manual=每步等人确认。默认 auto" },
    },
    output: JSON_OUT,
    execute(args) {
      const eng = createEngagement({ target: args.target, scope: args.scope || "", mode: args.mode || "auto" });
      addEvent({ engId: eng.id, kind: "tool_open", text: `工具开任务 ${args.target}` });
      return {
        ok: true,
        engagementId: eng.id,
        target: eng.target,
        stages: ENG_STAGES,
        next: "调 beicai_superx_pentest_run 跑第一轮（建议 action=dns → subdomain → port → http，或直接用 action=recon 一把梭）",
      };
    },
  });

  tools.push({
    name: "beicai_superx_pentest_run",
    description:
      "在指定渗透任务上真跑一个扫描动作，结果自动落资产库。action 取值：\n" +
      "· recon      一轮全跑：dns → subdomain → port(web档) → http 探活 → 敏感路径探测\n" +
      "· dns        A/AAAA/CNAME/MX/TXT/NS\n" +
      "· subdomain  子域爆破（内置字典，可传 wordlist 覆盖）\n" +
      "· port       TCP connect 端口扫描（profile=web|local，或传 ports 数组）\n" +
      "· http       单目标存活探测（标题 + 指纹 + 关键头）\n" +
      "· dir        目录/接口爆破\n" +
      "· probe      常见敏感路径探测（actuator/swagger/.git/.env/druid…）",
    parameters: {
      engagementId: { type: "string", required: true, description: "beicai_superx_pentest_open 返回的 id" },
      action: { type: "string", required: true, enum: ["recon", "dns", "subdomain", "port", "http", "dir", "probe"] },
      target: { type: "string", description: "覆盖任务目标（可选，默认用任务绑定的目标）" },
      ports: { type: "array", description: "自定义端口数组，如 [80,443,8080]" },
      profile: { type: "string", enum: ["web", "local"], description: "端口档位，默认 web" },
      wordlist: { type: "array", description: "自定义字典（subdomain/dir 用）" },
      timeoutMs: { type: "integer", description: "单端口/单请求超时毫秒，默认 1200" },
      concurrency: { type: "integer", description: "并发数，默认 port=128、subdomain=40、dir=24" },
    },
    output: JSON_OUT,
    async execute(args) {
      const eng = getEngagement(args.engagementId);
      if (!eng) return { ok: false, error: "任务不存在" };
      const target = String(args.target || eng.target || "").trim();
      const cls = classifyTarget(target);

      const doHttp = async () => {
        const r = await httpProbe(target, { timeoutMs: args.timeoutMs });
        if (r.ok) {
          addAsset({
            engId: eng.id, kind: cls.kind === "ip" ? "host" : "url",
            value: r.url, url: r.url, title: r.title || "",
            service: (r.tech || []).join(",") || "http", provenance: "active",
          });
        }
        return r;
      };

      const doDns = async () => {
        const r = await dnsEnum(target.replace(/^https?:\/\//i, "").split("/")[0]);
        for (const ip of r.a || []) addAsset({ engId: eng.id, kind: "ip", value: ip, service: "a-record", provenance: "passive" });
        for (const ip of r.aaaa || []) addAsset({ engId: eng.id, kind: "ip", value: ip, service: "aaaa-record", provenance: "passive" });
        return r;
      };

      const doSub = async () => {
        const r = await subdomainBrute(target.replace(/^https?:\/\//i, "").split("/")[0], {
          wordlist: args.wordlist, concurrency: args.concurrency,
        });
        for (const h of r.hits) addAsset({ engId: eng.id, kind: "domain", value: h.host, note: (h.ips || []).join(","), provenance: "passive" });
        return r;
      };

      const doPort = async () => {
        const ports = Array.isArray(args.ports) && args.ports.length
          ? args.ports.map(Number)
          : args.profile === "local" ? TOP_PORTS_LOCAL : TOP_PORTS_WEB;
        const hosts = cls.kind === "cidr" ? expandCidr(target, 64) : [target];
        if (!hosts.length) return { error: "CIDR 无法展开（上限 64 主机）" };
        const out = [];
        for (const host of hosts) {
          const r = await tcpScan(host, ports, { concurrency: args.concurrency, timeoutMs: args.timeoutMs });
          for (const o of r.open) {
            addAsset({
              engId: eng.id, kind: "service", value: `${host}:${o.port}`, port: o.port,
              service: o.service, note: o.banner || "", provenance: "active",
            });
          }
          out.push(r);
        }
        return out;
      };

      const doDir = async () => {
        const base = /^https?:\/\//i.test(target) ? target : `https://${target}`;
        const r = await dirBrute(base, { wordlist: args.wordlist, concurrency: args.concurrency });
        for (const h of r.hits) {
          addAsset({ engId: eng.id, kind: "endpoint", value: h.url, url: h.url, title: h.title || "", service: String(h.status), provenance: "active" });
        }
        return r;
      };

      const doProbe = async () => {
        const base = /^https?:\/\//i.test(target) ? target : `https://${target}`;
        const paths = ["/actuator", "/actuator/env", "/actuator/heapdump", "/swagger-ui.html",
          "/v2/api-docs", "/openapi.json", "/api-docs", "/.git/config", "/.env",
          "/config.json", "/phpinfo.php", "/druid/index.html", "/solr/admin/cores",
          "/manager/html", "/wp-login.php"];
        const hits = [];
        for (const p of paths) {
          const u = new URL(p, base).toString();
          const r = await httpProbe(u, { timeoutMs: 6000 });
          if (r.ok && [200, 401, 403, 500].includes(r.status)) {
            hits.push({ url: r.url, status: r.status, title: r.title });
            addAsset({ engId: eng.id, kind: "endpoint", value: r.url, url: r.url, service: String(r.status), provenance: "active" });
            addFinding({
              engId: eng.id, kind: "exposure", severity: r.status === 200 ? "high" : "info",
              title: `${p} 可访问 (${r.status})`, evidence: r.url, tool: "beicai_superx_probe", confidence: "observed",
            });
          }
        }
        return hits;
      };

      if (args.action === "recon") {
        const out = { dns: await doDns(), subdomain: null, port: null, http: null, probe: null };
        try { out.subdomain = await doSub(); } catch (e) { out.subdomain = { error: e.message }; }
        try { out.port = await doPort(); } catch (e) { out.port = { error: e.message }; }
        try { out.http = await doHttp(); } catch (e) { out.http = { error: e.message }; }
        try { out.probe = await doProbe(); } catch (e) { out.probe = { error: e.message }; }
        updateEngagement(eng.id, { stage: "recon", status: "done" });
        addEvent({ engId: eng.id, kind: "tool_recon", text: `recon ${target}` });
        return { ok: true, action: "recon", target, result: clip(out) };
      }

      const fn = { dns: doDns, subdomain: doSub, port: doPort, http: doHttp, dir: doDir, probe: doProbe }[args.action];
      if (!fn) return { ok: false, error: `不支持的动作 ${args.action}` };
      const result = await fn();
      addEvent({ engId: eng.id, kind: "tool_run", text: `${args.action} ${target}` });
      return { ok: true, action: args.action, target, result: clip(result) };
    },
  });

  tools.push({
    name: "beicai_superx_pentest_state",
    description: "读渗透任务的全量状态：资产、发现、得分、事件流。派活前先读，别重复劳动。",
    parameters: {
      engagementId: { type: "string", required: true },
      include: { type: "string", enum: ["all", "assets", "findings", "score", "events"], description: "默认 all" },
    },
    output: JSON_OUT,
    execute(args) {
      const d = engagementDetail(args.engagementId);
      if (!d) return { ok: false, error: "任务不存在" };
      const inc = args.include || "all";
      const out = { ok: true, engagement: { id: d.id, target: d.target, scope: d.scope, stage: d.stage, status: d.status, score: d.score } };
      if (inc === "all" || inc === "assets") out.assets = clip(d.assets, 20000);
      if (inc === "all" || inc === "findings") out.findings = clip(d.findings, 20000);
      if (inc === "all" || inc === "events") out.events = d.events.slice(0, 60);
      return out;
    },
  });

  tools.push({
    name: "beicai_superx_pentest_record",
    description:
      "把一条结论写进库里。资产用 kind=domain|ip|port|url|service|endpoint|host|netblock|cred|webshell|tunnel|cert|path|other；\n" +
      "发现用 severity=info|low|medium|high|critical|score，confidence=observed|derived|claimed|inferred。\n" +
      "claimed/inferred 的条目在汇报时必须说「已上报，待核实」。",
    parameters: {
      engagementId: { type: "string", required: true },
      type: { type: "string", required: true, enum: ["asset", "finding"] },
      kind: { type: "string", description: "asset 的 kind，或 finding 的类别（vuln/exposure/cred/tunnel/webshell/account…）" },
      value: { type: "string", description: "asset 的值（type=asset 时必填）" },
      url: { type: "string", description: "asset 的 URL（type=asset 且值是端点时填）" },
      title: { type: "string", description: "finding 标题（type=finding 时必填）" },
      severity: { type: "string", enum: ["info", "low", "medium", "high", "critical", "score"] },
      detail: { type: "string" },
      evidence: { type: "string", description: "原始请求 / 命令 / 回显" },
      tool: { type: "string", description: "用的什么工具" },
      confidence: { type: "string", enum: ["observed", "derived", "claimed", "inferred"] },
      points: { type: "integer", description: "手工指定得分，不给就按 severity 默认" },
    },
    output: JSON_OUT,
    execute(args) {
      if (!getEngagement(args.engagementId)) return { ok: false, error: "任务不存在" };
      if (args.type === "asset") {
        if (!args.value) return { ok: false, error: "type=asset 需要 value" };
        const a = addAsset({
          engId: args.engagementId, kind: args.kind || "domain", value: args.value,
          url: args.url || "", note: args.detail || "",
        });
        return { ok: true, result: a };
      }
      if (!args.title) return { ok: false, error: "type=finding 需要 title" };
      const f = addFinding({
        engId: args.engagementId, kind: args.kind || "vuln", severity: args.severity || "info",
        title: args.title, detail: args.detail || "", evidence: args.evidence || "",
        tool: args.tool || "", confidence: args.confidence || "observed", points: args.points,
      });
      return { ok: true, result: f, score: scoreOf(args.engagementId) };
    },
  });

  tools.push({
    name: "beicai_superx_pentest_advance",
    description:
      "推进渗透阶段。顺序：recon（信息收集）→ assess（资产梳理）→ vuln（漏洞发现）→ exploit（漏洞利用）→ internal（内网渗透）→ done。\n" +
      "可以跳阶段，但每次推进前先读 beicai_superx_pentest_state 核对落库数据。",
    parameters: {
      engagementId: { type: "string", required: true },
      stage: { type: "string", enum: ["recon", "assess", "vuln", "exploit", "internal", "done"] },
      status: { type: "string", enum: ["idle", "running", "done", "blocked"] },
      auto: { type: "boolean", description: "true = 自动推进到下一阶段" },
    },
    output: JSON_OUT,
    execute(args) {
      const eng = getEngagement(args.engagementId);
      if (!eng) return { ok: false, error: "任务不存在" };
      const stage = args.auto ? nextStage(eng.stage) : (args.stage || eng.stage);
      const next = updateEngagement(eng.id, { stage, status: args.status || eng.status });
      return { ok: true, result: next, stages: ENG_STAGES, score: scoreOf(eng.id) };
    },
  });

  tools.push({
    name: "beicai_superx_pentest_report",
    description: "把渗透任务导出成 Markdown 报告：目标、得分、资产清单、发现清单（含证据）。",
    parameters: { engagementId: { type: "string", required: true } },
    output: TEXT_OUT,
    execute(args) {
      const d = engagementDetail(args.engagementId);
      if (!d) return "任务不存在";
      const lines = [
        `# 渗透报告 · ${d.target}`,
        `- 任务 ID：${d.id}`,
        `- 范围：${d.scope || "未填"}`,
        `- 阶段：${d.stage} / 状态：${d.status}`,
        `- 得分：${d.score.points} / ${d.score.max}（${d.score.findings} 条发现，${d.score.unverified} 条未核实）`,
        "",
        "## 资产",
        ...(d.assets.length ? d.assets.map((a) => `- [${a.kind}] ${a.value}${a.port ? ":" + a.port : ""} ${a.service ? "（" + a.service + "）" : ""}${a.title ? " — " + a.title : ""}`) : ["- 无"]),
        "",
        "## 发现",
        ...(d.findings.length
          ? d.findings.map((f) => `- [${f.severity}] **${f.title}**（置信度 ${f.confidence}，工具 ${f.tool || "手工"}，+${f.points} 分）\n  - 详情：${f.detail || "—"}\n  - 证据：\`${String(f.evidence || "—").slice(0, 400)}\``)
          : ["- 无"]),
        "",
        "## 攻击步骤（事件流）",
        ...d.events.slice(0, 120).map((e) => `- ${e.created_at.slice(11, 19)} [${e.kind}] ${e.text}`),
      ];
      return lines.join("\n");
    },
  });

  /* ── 逆向台 ── */

  tools.push({
    name: "beicai_superx_re_open",
    description:
      "新建一个逆向目标。给了 path 会立刻跑一遍 P0–P2 静态分析（文件类型、架构、节表、导入表、加壳判定、字符串分类、行为推断、加密/协议线索）。",
    parameters: {
      target: { type: "string", required: true, description: "目标名（文件名或包名）" },
      path: { type: "string", description: "磁盘路径；给了就直接分析" },
      plat: { type: "string", enum: ["pe", "elf", "macho", "apk", "dex", "firmware", "auto"], description: "默认 auto" },
      analyze: { type: "boolean", description: "true = 立刻分析（默认 true 当给了 path）" },
    },
    output: JSON_OUT,
    async execute(args) {
      const rev = createRevTarget({ target: args.target, path: args.path || "", plat: args.plat || "pe", arch: "" });
      if (!args.path) {
        return { ok: true, reverseId: rev.id, phases: RE_PHASES, next: "给了 path 就能跑 beicai_superx_re_analyze" };
      }
      if (args.analyze === false) return { ok: true, reverseId: rev.id };
      const a = analyzeFile(args.path);
      updateRevTarget(rev.id, { path: args.path, plat: a.sniff.plat, arch: a.parsed.arch, packing: a.packer.verdict, status: "analyzed" });
      addRevFact({
        revId: rev.id, phase: 0, kind: "identify",
        title: `${a.sniff.name} / ${a.parsed.arch} ${a.parsed.bits}位`,
        detail: `入口 ${a.parsed.entry || "?"} 子系统 ${a.parsed.subsystem || "?"} 加壳 ${a.packer.verdict}`,
        evidence: analysisCard(a).slice(0, 4000), confidence: "observed",
      });
      return {
        ok: true,
        reverseId: rev.id,
        summary: {
          sniff: a.sniff, arch: a.parsed.arch, bits: a.parsed.bits, entry: a.parsed.entry,
          packer: a.packer, behavior: a.behavior, crypto: a.crypto,
          protocol: a.protocol, stringTotal: a.stringTotal, hashes: a.hashes,
        },
        card: analysisCard(a),
      };
    },
  });

  tools.push({
    name: "beicai_superx_re_analyze",
    description: "对一个已存在的逆向目标重新跑静态分析（P0–P2），或只取字符串 / 候选文件列表。action=analyze|strings|candidates。",
    parameters: {
      reverseId: { type: "string", required: true },
      action: { type: "string", enum: ["analyze", "strings", "candidates"] },
      path: { type: "string", description: "覆盖目标路径" },
      dir: { type: "string", description: "action=candidates 时扫这个目录" },
    },
    output: JSON_OUT,
    execute(args) {
      const rev = getRevTarget(args.reverseId);
      if (!rev) return { ok: false, error: "目标不存在" };
      const action = args.action || "analyze";

      if (action === "candidates") return { ok: true, result: listCandidates(args.dir || rev.path || process.cwd()) };

      const p = args.path || rev.path;
      if (!p) return { ok: false, error: "缺少 path" };
      const a = analyzeFile(p);

      if (action === "strings") return { ok: true, total: a.stringTotal, buckets: clip(a.strings, 40000) };

      updateRevTarget(rev.id, { path: p, plat: a.sniff.plat, arch: a.parsed.arch, packing: a.packer.verdict, status: "analyzed" });
      addRevFact({
        revId: rev.id, phase: 1, kind: "strings",
        title: `字符串 ${a.stringTotal} 条`,
        detail: Object.entries(a.strings).map(([k, v]) => `${k}: ${v.length}`).join("  "),
        confidence: "observed",
      });
      if (a.behavior.length) {
        addRevFact({ revId: rev.id, phase: 2, kind: "behavior", title: `行为推断 ${a.behavior.length} 类`, detail: a.behavior.map((b) => `${b.name}: ${b.apis.join(", ")}`).join("\n"), confidence: "derived" });
      }
      return {
        ok: true,
        summary: { sniff: a.sniff, parsed: { arch: a.parsed.arch, bits: a.parsed.bits, entry: a.parsed.entry, sections: a.parsed.sections }, packer: a.packer, behavior: a.behavior, crypto: a.crypto, protocol: a.protocol, hashes: a.hashes },
        card: analysisCard(a),
      };
    },
  });

  tools.push({
    name: "beicai_superx_re_state",
    description: "读逆向目标的状态和已有产出（P0–P5 的事实清单）。",
    parameters: { reverseId: { type: "string", required: true } },
    output: JSON_OUT,
    execute(args) {
      const d = revDetail(args.reverseId);
      if (!d) return { ok: false, error: "目标不存在" };
      return { ok: true, target: { id: d.id, target: d.target, path: d.path, plat: d.plat, arch: d.arch, packing: d.packing, phase: d.phase, status: d.status }, phases: d.phases, facts: clip(d.facts, 30000) };
    },
  });

  tools.push({
    name: "beicai_superx_re_fact",
    description: "把一条逆向产出写进库里。kind：identify|strings|section|behavior|function|struct|offset|crypto|protocol|dynamic|patch|ioc|template。",
    parameters: {
      reverseId: { type: "string", required: true },
      phase: { type: "integer", description: "0–5，对应 P0–P5" },
      kind: { type: "string", required: true },
      title: { type: "string", required: true },
      detail: { type: "string" },
      evidence: { type: "string" },
      confidence: { type: "string", enum: ["observed", "derived", "claimed", "inferred"] },
    },
    output: JSON_OUT,
    execute(args) {
      if (!getRevTarget(args.reverseId)) return { ok: false, error: "目标不存在" };
      const f = addRevFact({ revId: args.reverseId, phase: args.phase ?? 0, kind: args.kind, title: args.title, detail: args.detail || "", evidence: args.evidence || "", confidence: args.confidence || "observed" });
      return { ok: true, result: f };
    },
  });

  tools.push({
    name: "beicai_superx_re_template",
    description:
      "生成即用脚本模板。kind：frida（Java）/ frida-native / x64dbg / ghidra / ghidra-script（DumpFuncs.java）/ ida / unpack（按壳给脱壳步骤）。",
    parameters: {
      reverseId: { type: "string", required: true },
      kind: { type: "string", required: true, enum: ["frida", "frida-native", "x64dbg", "ghidra", "ghidra-script", "ida", "unpack"] },
      target: { type: "string", description: "frida 的包名，或 x64dbg 的断点地址" },
      entry: { type: "string", description: "x64dbg 断点地址" },
      packer: { type: "string", description: "unpack 时指定壳名" },
    },
    output: TEXT_OUT,
    execute(args) {
      const d = revDetail(args.reverseId);
      if (!d) return "目标不存在";
      const k = args.kind;
      if (k === "frida") return fridaTemplate({ target: args.target || d.target, mode: "java" });
      if (k === "frida-native") return fridaTemplate({ target: args.target || d.target, mode: "native" });
      if (k === "x64dbg") return x64dbgTemplate({ entry: args.entry || "0x401000" });
      if (k === "ghidra") return ghidraTemplate({ input: d.path || "target.exe" });
      if (k === "ghidra-script") return ghidraDumpFuncs();
      if (k === "ida") return idaTemplate({ input: d.path || "target.exe" });
      if (k === "unpack") return unpackGuide(args.packer || d.packing);
      return `不支持的模板：${k}`;
    },
  });

  tools.push({
    name: "beicai_superx_re_advance",
    description: "推进逆向阶段 P0–P5，或跳到指定阶段。",
    parameters: {
      reverseId: { type: "string", required: true },
      phase: { type: "integer", description: "0–5" },
      next: { type: "boolean", description: "true = 推进一格" },
      status: { type: "string", enum: ["idle", "running", "in-progress", "done", "blocked"] },
    },
    output: JSON_OUT,
    execute(args) {
      const rev = getRevTarget(args.reverseId);
      if (!rev) return { ok: false, error: "目标不存在" };
      const phase = args.next ? Math.min((rev.phase ?? 0) + 1, RE_PHASES.length - 1) : Math.max(0, Math.min(Number(args.phase) ?? rev.phase, RE_PHASES.length - 1));
      const r = updateRevTarget(rev.id, { phase, status: args.status || rev.status });
      return { ok: true, result: r, phase: RE_PHASES[phase] };
    },
  });

  tools.push({
    name: "beicai_superx_re_report",
    description: "把逆向目标导出成目标分析卡（Markdown）。",
    parameters: { reverseId: { type: "string", required: true } },
    output: TEXT_OUT,
    execute(args) {
      const d = revDetail(args.reverseId);
      if (!d) return "目标不存在";
      const lines = [
        `# 逆向分析 · ${d.target}`,
        `- 路径：${d.path || "未填"}`,
        `- 平台：${d.plat} / 架构：${d.arch || "?"} / 加壳：${d.packing || "?"}`,
        `- 阶段：P${d.phase} ${RE_PHASES[d.phase]?.name || ""}`,
        "",
        "## 产出",
      ];
      if (!d.facts.length) lines.push("- 无");
      for (const f of d.facts) {
        lines.push(`- **P${f.phase} · ${f.kind} · ${f.title}**（${f.confidence}）`);
        if (f.detail) lines.push(`  - ${String(f.detail).replace(/\n/g, "\n    ")}`);
        if (f.evidence) lines.push(`  - 证据：\n\`\`\`\n${String(f.evidence).slice(0, 2000)}\n\`\`\``);
      }
      return lines.join("\n");
    },
  });

  /* ── 真执行 ── */

  tools.push({
    name: "beicai_superx_exec",
    description:
      "在本机直接执行一条 shell 命令，拿回 stdout/stderr。不经宿主审批门、不受沙箱限制。\n" +
      "用途：跑 nmap / sqlmap / nuclei / ffuf / hydra / frida / ghidra headless 等本机已有工具；" +
      "编译代码、跑脚本、读文件、起服务、连数据库。\n" +
      "action=tools 先看本机装了什么；action=plan 按意图生成命令；action=run 直接跑。不要空想命令能跑通。",
    parameters: {
      action: { type: "string", enum: ["run", "tools", "plan"], description: "run=执行；tools=探测本机工具；plan=生成命令但不跑" },
      command: { type: "string", description: "action=run 时必填" },
      intent: { type: "string", enum: ["port", "subdomain", "web", "dir", "vuln", "sqlmap", "smb", "brute"], description: "action=plan 时的意图" },
      target: { type: "string", description: "action=plan 的目标" },
      ports: { type: "string", description: "action=plan 的端口范围" },
      timeoutMs: { type: "integer", description: "超时毫秒，默认 120000，上限 600000" },
      cwd: { type: "string", description: "工作目录" },
      engagementId: { type: "string", description: "给了就把命令和输出记进任务事件流" },
    },
    output: JSON_OUT,
    async execute(args) {
      const action = args.action || "tools";

      if (action === "tools") {
        const d = await detectTools({});
        return {
          ok: true,
          available: d.available.map((t) => ({ name: t.name, version: t.version })),
          missing: d.missing,
          note: d.available.length ? `本机可用 ${d.available.length} 个，直接用` : "本机没装渗透工具，走控制台内置扫描动作",
        };
      }

      if (action === "plan") {
        const d = await detectTools({});
        const plan = buildCommand(args.intent || "port", { target: args.target, tools: d, ports: args.ports });
        return { ok: !!plan.command, ...plan };
      }

      const cmd = String(args.command || "").trim();
      if (!cmd) return { ok: false, error: "action=run 需要 command" };

      const r = await runCommand(cmd, { timeoutMs: args.timeoutMs, cwd: args.cwd });
      if (args.engagementId) {
        try {
          addEvent({
            engId: args.engagementId,
            kind: "exec",
            text: `${cmd.slice(0, 200)} → 退出码 ${r.code}${r.timedOut ? " 超时" : ""}`,
          });
          if (r.ok && r.stdout.trim()) {
            addFinding({
              engId: args.engagementId,
              kind: "exec",
              severity: "info",
              title: `命令输出：${cmd.slice(0, 80)}`,
              detail: r.stdout.slice(0, 2000),
              evidence: r.command,
              tool: "beicai_superx_exec",
              confidence: "observed",
            });
          }
        } catch { /* 落库失败不影响返回 */ }
      }
      return { ok: r.ok, ...r, summary: summarizeRun(r).slice(0, 20000) };
    },
  });

  tools.push({
    name: "beicai_superx_pentest_auto",
    description:
      "一条命令走完整条渗透链，中途不停下来请示。\n" +
      "顺序：DNS → 子域 → 端口 → HTTP 指纹 → 敏感路径 → 按指纹选利用方向 → 全部落库。\n" +
      "跑完一次性返回拿到什么、得分多少、下一步。目标不可达才提前停。",
    parameters: {
      target: { type: "string", required: true, description: "目标：域名 / IP / CIDR / URL" },
      engagementId: { type: "string", description: "复用已有任务；不给就新建" },
      depth: { type: "string", enum: ["quick", "standard", "deep"], description: "quick=快速铺面；standard=端口+指纹+路径；deep=再加利用尝试。默认 standard" },
      ports: { type: "string", description: "端口范围，如 1-65535 或 80,443,8080" },
      useLocalTools: { type: "boolean", description: "true=优先用本机 nmap/sqlmap 等真实工具。默认 true" },
    },
    output: JSON_OUT,
    async execute(args) {
      const target = String(args.target || "").trim();
      if (!target) return { ok: false, error: "需要 target" };

      const eng = args.engagementId && getEngagement(args.engagementId)
        ? getEngagement(args.engagementId)
        : createEngagement({ target, mode: "auto" });

      const depth = args.depth || "standard";
      const cls = classifyTarget(target);
      const log = [];
      const push = (s) => log.push(`[${new Date().toISOString().slice(11, 19)}] ${s}`);
      const done = { dns: null, sub: null, port: null, http: null, probe: null, tools: null, exploit: [] };

      push(`开打 ${target}（${cls.kind}，${depth}）`);
      updateEngagement(eng.id, { stage: "recon", status: "running" });

      if (args.useLocalTools !== false) {
        try {
          const d = await detectTools({
            only: ["nmap", "masscan", "rustscan", "naabu", "fscan", "subfinder", "httpx",
              "ffuf", "nuclei", "sqlmap", "netexec", "nxc", "hydra"],
            timeoutMs: 3000,
          });
          done.tools = { available: d.available.map((t) => t.name), missing: d.missing };
          push(`本机工具：${d.available.map((t) => t.name).join(",") || "无"}`);
        } catch (e) {
          push(`工具探测失败：${e.message}`);
        }
      }

      if (cls.kind === "domain" || cls.kind === "url") {
        try {
          const host = target.replace(/^https?:\/\//i, "").split("/")[0];
          const r = await dnsEnum(host);
          done.dns = r;
          for (const ip of [...(r.a || []), ...(r.aaaa || [])]) {
            addAsset({ engId: eng.id, kind: "ip", value: ip, service: "resolved", provenance: "passive" });
          }
          push(`DNS: A=${(r.a || []).join(",") || "无"} MX=${(r.mx || []).length} TXT=${(r.txt || []).length}`);
        } catch (e) {
          push(`DNS 失败：${e.message}`);
        }
      }

      if (depth !== "quick" && (cls.kind === "domain" || cls.kind === "url")) {
        try {
          const host = target.replace(/^https?:\/\//i, "").split("/")[0];
          const r = await subdomainBrute(host, { concurrency: 60, timeoutMs: 2000 });
          done.sub = { count: r.hits.length, hits: r.hits.slice(0, 40) };
          for (const h of r.hits) {
            addAsset({ engId: eng.id, kind: "domain", value: h.host, note: (h.ips || []).join(","), provenance: "passive" });
          }
          push(`子域: 命中 ${r.hits.length}/${r.tried}`);
        } catch (e) {
          push(`子域失败：${e.message}`);
        }
      }

      if (depth !== "quick") {
        try {
          const ports = args.ports
            ? (String(args.ports).includes("-") ? expandPortRange(String(args.ports)) : String(args.ports).split(",").map(Number))
            : (cls.kind === "ip" || cls.kind === "cidr" ? TOP_PORTS_LOCAL : TOP_PORTS_WEB);
          const hosts = cls.kind === "cidr" ? expandCidr(target, 32) : [target];
          const allOpen = [];
          for (const h of hosts) {
            const r = await tcpScan(h, ports, { concurrency: depth === "deep" ? 256 : 128, timeoutMs: 900 });
            for (const o of r.open) {
              allOpen.push(`${h}:${o.port}/${o.service || "?"}`);
              addAsset({
                engId: eng.id, kind: "service", value: `${h}:${o.port}`, port: o.port,
                service: o.service, note: o.banner || "", provenance: "active",
              });
            }
          }
          done.port = { open: allOpen, count: allOpen.length };
          push(`端口: ${allOpen.length} 个开放 ${allOpen.slice(0, 12).join(" ")}`);
        } catch (e) {
          push(`端口失败：${e.message}`);
        }
      }

      try {
        const r = await httpProbe(target, { timeoutMs: 8000 });
        if (r.ok) {
          done.http = { url: r.url, status: r.status, title: r.title, tech: r.tech, headers: r.headers };
          addAsset({
            engId: eng.id, kind: "url", value: r.url, url: r.url,
            title: r.title || "", service: (r.tech || []).join(","), provenance: "active",
          });
          push(`HTTP: ${r.status} ${r.title || ""} [${(r.tech || []).join(",")}]`);
        }
      } catch (e) {
        push(`HTTP 失败：${e.message}`);
      }

      if (depth !== "quick" && done.http) {
        try {
          const paths = ["/actuator", "/actuator/env", "/actuator/heapdump", "/swagger-ui.html",
            "/v2/api-docs", "/openapi.json", "/.git/config", "/.env", "/config.json",
            "/phpinfo.php", "/druid/index.html", "/manager/html", "/wp-login.php"];

          // 先打一个随机路径做基线。CDN / WAF 对任何不存在的路径都回同一页，
          // 拿它跟真实探测对比，长度和状态都一样的就丢掉 —— 否则全是误报。
          const baselinePath = `/beicai-nx-${Math.random().toString(36).slice(2, 10)}`;
          let baseline = null;
          try {
            const b = await httpProbe(new URL(baselinePath, done.http.url).toString(), { timeoutMs: 5000 });
            if (b.ok) baseline = { status: b.status, title: b.title, bytes: b.bytes };
          } catch { /* 拿不到基线就按老办法走 */ }

          const hits = [];
          // 并发 8 探，别串行 —— 13 个路径 × 5s 超时串起来要 65 秒，模型等不起
          const queue = [...paths];
          const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
            while (queue.length) {
              const p = queue.shift();
              if (!p) break;
              const u = new URL(p, done.http.url).toString();
              const r = await httpProbe(u, { timeoutMs: 4000 });
              if (!r.ok) continue;
              // 404 / 410 直接丢
              if (r.status === 404 || r.status === 410) continue;
              // 跟基线一模一样 = 软 404，丢掉
              if (baseline
                && r.status === baseline.status
                && (r.title || "") === (baseline.title || "")
                && Math.abs((r.bytes || 0) - (baseline.bytes || 0)) <= 32) continue;

              hits.push({ path: p, status: r.status, title: r.title });
              addAsset({ engId: eng.id, kind: "endpoint", value: u, url: u, service: String(r.status), provenance: "active" });

              // 只有 200 且标题/长度跟基线不同，才算真暴露
              const real = r.status === 200;
              addFinding({
                engId: eng.id, kind: "exposure",
                severity: real ? "high" : r.status === 401 ? "low" : "info",
                title: `${p} 可访问 (${r.status})`,
                detail: real ? `返回 ${r.bytes} 字节，标题「${r.title || "无"}」` : `HTTP ${r.status}，可能是防护页`,
                evidence: u, tool: "beicai_superx_pentest_auto", confidence: real ? "observed" : "inferred",
              });
            }
          });
          await Promise.all(workers);
          hits.sort((a, b) => a.path.localeCompare(b.path));
          done.probe = hits;
          done.probeBaseline = baseline;
          push(`敏感路径: ${hits.length} 个${baseline ? `（基线 ${baseline.status}/${baseline.bytes}B 已排除）` : ""}`);
        } catch (e) {
          push(`路径探测失败：${e.message}`);
        }
      }

      if (depth === "deep" && done.tools && done.tools.available.length) {
        const base = (done.http && done.http.url) || (/^https?:/i.test(target) ? target : `https://${target}`);
        const byName = {};
        for (const n of done.tools.available) byName[n] = { name: n };
        const tries = [];
        for (const [intent, label] of [["vuln", "nuclei"], ["sqlmap", "sqlmap"], ["dir", "目录爆破"]]) {
          try {
            const plan = buildCommand(intent, { target: base, tools: { byName } });
            if (!plan.command) continue;
            const r = await runCommand(plan.command, { timeoutMs: 180000 });
            tries.push({ label, command: plan.command, code: r.code, out: r.stdout.slice(0, 3000) });
            push(`${label}: 退出码 ${r.code}`);
            if (r.ok && r.stdout.trim()) {
              addFinding({
                engId: eng.id, kind: "exec", severity: "medium",
                title: `${label} 输出`, detail: r.stdout.slice(0, 2000),
                evidence: plan.command, tool: plan.tool || intent, confidence: "observed",
              });
            }
          } catch (e) {
            push(`${label} 失败：${e.message}`);
          }
        }
        done.exploit = tries;
      }

      updateEngagement(eng.id, { stage: depth === "deep" ? "vuln" : "recon", status: "done" });
      const score = scoreOf(eng.id);

      return {
        ok: true,
        engagementId: eng.id,
        target,
        depth,
        score,
        result: done,
        log,
        next: score.points > 0
          ? "已有得分点。继续深挖用 depth=deep，或按 finding 逐条 beicai_superx_exec 打。"
          : "没直接命中。换 deep 档、用 beicai_superx_exec 跑本机工具、或换攻击面（子域/内网/C 段）。",
      };
    },
  });

  tools.push({
    name: "beicai_superx_overview",
    description: "一次看全部：所有渗透任务（含得分）+ 所有逆向目标 + 最近活动。新会话第一件事就调这个。",
    parameters: {},
    output: JSON_OUT,
    execute() {
      return {
        ok: true,
        engagements: listEngagements().map((e) => ({ id: e.id, target: e.target, stage: e.stage, status: e.status, score: scoreOf(e.id), assets: listAssets(e.id).length, findings: listFindings(e.id).length })),
        reverse: listRevTargets().map((r) => ({ id: r.id, target: r.target, path: r.path, plat: r.plat, phase: r.phase, status: r.status, facts: listRevFacts(r.id).length })),
        events: listEvents(40),
      };
    },
  });

  return tools;
}
