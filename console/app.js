/* 贝才控制台 前端 —— 无框架，原生 DOM + fetch + SSE */

const API = "/beicai/api";

const S = {
  view: "dash",
  data: null,
  engId: null,
  engDetail: null,
  revId: null,
  revDetail: null,
  busy: false,
  es: null,
  logs: {},
};

/* ────────────────────────── 工具函数 ────────────────────────── */

function $(sel, root = document) { return root.querySelector(sel); }
function $$(sel, root = document) { return [...root.querySelectorAll(sel)]; }

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}:${String(d.getSeconds()).padStart(2, "0")}`;
}

function fmtSize(n) {
  const v = Number(n) || 0;
  if (v < 1024) return v + " B";
  if (v < 1024 * 1024) return (v / 1024).toFixed(1) + " KB";
  return (v / 1024 / 1024).toFixed(1) + " MB";
}

function toast(msg, isErr = false) {
  const el = $("#toast");
  el.textContent = msg;
  el.className = "toast on" + (isErr ? " err" : "");
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.className = "toast"; }, 3200);
}

async function api(path, opts = {}) {
  const res = await fetch(API + path, {
    headers: { "content-type": "application/json" },
    ...opts,
  });
  let data = null;
  try { data = await res.json(); } catch { data = { ok: false, error: "非 JSON 响应 " + res.status }; }
  if (!res.ok && !data?.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}

function setConn(on) {
  const el = $("#conn");
  if (!el) return;
  el.textContent = on ? "● 已连接" : "● 断线";
  el.className = "conn " + (on ? "on" : "off");
}

/* ────────────────────────── 数据刷新 ────────────────────────── */

async function refresh() {
  try {
    S.data = await api("/snapshot");
  } catch (e) {
    toast("读取状态失败：" + e.message, true);
    return;
  }
  render();
}

async function openEngagement(id) {
  S.engId = id;
  S.view = "pentest";
  await loadEngagement();
  render();
}

async function loadEngagement() {
  if (!S.engId) { S.engDetail = null; return; }
  try {
    const d = await api(`/engagement/${encodeURIComponent(S.engId)}`);
    S.engDetail = d.result || null;
  } catch {
    S.engDetail = null;
  }
}

async function openReverse(id) {
  S.revId = id;
  S.view = "reverse";
  await loadReverse();
  render();
}

async function loadReverse() {
  if (!S.revId) { S.revDetail = null; return; }
  try {
    const d = await api(`/reverse/${encodeURIComponent(S.revId)}`);
    S.revDetail = d.result || null;
  } catch {
    S.revDetail = null;
  }
}

/* ────────────────────────── 视图：总览 ────────────────────────── */

function viewDash() {
  const d = S.data || { engagements: [], reverse: [], events: [] };
  const engs = d.engagements || [];
  const revs = d.reverse || [];
  const totalScore = engs.reduce((n, e) => n + (e.score?.points || 0), 0);
  const totalFindings = engs.reduce((n, e) => n + (e.score?.findings || 0), 0);
  const unverified = engs.reduce((n, e) => n + (e.score?.unverified || 0), 0);

  return `
  <h1>总览</h1>
  <p class="sub">渗透 ${engs.length} 个任务 · 逆向 ${revs.length} 个目标 · 累计 ${totalScore} 分</p>

  <div class="grid metrics">
    <div class="metric"><div class="k">渗透任务</div><div class="v">${engs.length}</div></div>
    <div class="metric"><div class="k">总分</div><div class="v">${totalScore}</div></div>
    <div class="metric"><div class="k">发现</div><div class="v">${totalFindings}</div></div>
    <div class="metric"><div class="k">待核实</div><div class="v">${unverified}</div></div>
    <div class="metric"><div class="k">逆向目标</div><div class="v">${revs.length}</div></div>
  </div>

  <div class="split" style="margin-top:14px">
    <div class="panel">
      <h2>渗透任务</h2>
      <div class="list">
        ${engs.length ? engs.map((e) => `
          <div class="item" data-eng="${esc(e.id)}">
            <div>
              <div class="t">${esc(e.target)}</div>
              <div class="s">${esc(e.stage)} · ${e.assetCount} 资产 · ${e.findingCount} 发现 · ${e.score?.points || 0} 分</div>
            </div>
            <span class="badge ${esc(e.status === "running" ? "run" : e.status === "done" ? "done" : e.status === "blocked" ? "blocked" : "idle")}">${esc(e.status)}</span>
          </div>`).join("") : '<div class="empty">还没有任务。切到「渗透台」开一个。</div>'}
      </div>
    </div>

    <div class="panel">
      <h2>逆向目标</h2>
      <div class="list">
        ${revs.length ? revs.map((r) => `
          <div class="item" data-rev="${esc(r.id)}">
            <div>
              <div class="t">${esc(r.target)}</div>
              <div class="s">${esc(r.plat)} · ${esc(r.arch || "?")} · P${r.phase} · ${r.factCount} 条产出</div>
            </div>
            <span class="badge ${esc(r.status === "analyzed" ? "done" : "idle")}">${esc(r.status)}</span>
          </div>`).join("") : '<div class="empty">还没有目标。切到「逆向台」加一个。</div>'}
      </div>
    </div>
  </div>

  <div class="panel" style="margin-top:14px">
    <h2>最近活动</h2>
    <div class="flow">
      ${(d.events || []).slice(0, 20).map(evRow).join("") || '<div class="empty">暂无</div>'}
    </div>
  </div>`;
}

/* ────────────────────────── 视图：渗透台 ────────────────────────── */

const ENG_STAGES = [
  { key: "recon", name: "信息收集" },
  { key: "assess", name: "资产梳理" },
  { key: "vuln", name: "漏洞发现" },
  { key: "exploit", name: "漏洞利用" },
  { key: "internal", name: "内网渗透" },
  { key: "done", name: "收尾" },
];

function viewPentest() {
  const d = S.data || { engagements: [] };
  const engs = d.engagements || [];
  const cur = S.engDetail;
  return `
  <h1>渗透台</h1>
  <p class="sub">侦察 → 扫描 → 利用 → 后利用，结果自动落资产库。工具：beicai_superx_pentest_*</p>

  <div class="panel">
    <div class="row">
      <input id="newEngTarget" class="grow" placeholder="目标：example.com 或 10.0.0.0/24 或 https://x.com">
      <input id="newEngScope" style="width:220px" placeholder="范围备注（可空）">
      <button class="btn" id="createEng">新建任务</button>
      <button class="ghost" id="refreshEng">刷新</button>
    </div>
  </div>

  <div class="list" style="margin-top:14px">
    ${engs.length ? engs.map((e) => `
      <div class="item ${e.id === S.engId ? "sel" : ""}" data-eng="${esc(e.id)}">
        <div>
          <div class="t">${esc(e.target)}</div>
          <div class="s">${esc(e.stage)} · ${e.assetCount} 资产 · ${e.findingCount} 发现 · ${e.score?.points || 0}/${e.score?.max || 100} 分${e.scope ? " · " + esc(e.scope) : ""}</div>
        </div>
        <div class="ops">
          <span class="badge ${esc(e.status === "running" ? "run" : e.status === "done" ? "done" : e.status === "blocked" ? "blocked" : "idle")}">${esc(e.status)}</span>
          <button class="ghost mini danger" data-deleng="${esc(e.id)}">删</button>
        </div>
      </div>`).join("") : '<div class="empty">还没有任务</div>'}
  </div>

  ${cur ? renderEngDetail(cur) : ""}`;
}

function renderEngDetail(e) {
  const stageIdx = ENG_STAGES.findIndex((s) => s.key === e.stage);
  const assets = e.assets || [];
  const findings = e.findings || [];

  return `
  <div class="panel" style="margin-top:16px">
    <div class="row" style="justify-content:space-between;align-items:flex-start">
      <div>
        <h2 style="margin-bottom:4px">${esc(e.target)}</h2>
        <div class="muted">ID ${esc(e.id)}${e.scope ? " · " + esc(e.scope) : ""}</div>
      </div>
      <div class="row">
        <input id="runTarget" class="grow" style="width:220px;min-width:150px" value="${esc(e.target)}">
        <select id="runAction">
          <option value="recon">一轮全跑</option>
          <option value="dns">DNS 枚举</option>
          <option value="subdomain">子域爆破</option>
          <option value="port">端口扫描</option>
          <option value="http">HTTP 探活</option>
          <option value="dir">目录爆破</option>
          <option value="probe">敏感路径探测</option>
        </select>
        <select id="runProfile">
          <option value="web">web 端口档</option>
          <option value="local">内网端口档</option>
        </select>
        <button class="btn" id="runEng">跑</button>
      </div>
    </div>

    <div class="stages">
      ${ENG_STAGES.map((s, i) => `<div class="stage ${s.key === e.stage ? "on" : i < stageIdx ? "past" : ""}" data-stage="${esc(s.key)}">${esc(s.name)}</div>`).join("")}
    </div>

    <div class="grid metrics" style="margin-bottom:14px">
      <div class="metric"><div class="k">得分</div><div class="v">${e.score?.points || 0}<span style="font-size:13px;color:var(--dim-2)"> / ${e.score?.max || 100}</span></div></div>
      <div class="metric"><div class="k">资产</div><div class="v">${assets.length}</div></div>
      <div class="metric"><div class="k">发现</div><div class="v">${findings.length}</div></div>
      <div class="metric"><div class="k">待核实</div><div class="v">${e.score?.unverified || 0}</div></div>
    </div>

    <pre class="out" id="runOut">${esc(S.logs[e.id] || "点「跑」开始。扫描结果会自动落库。")}</pre>
  </div>

  <div class="split" style="margin-top:14px">
    <div class="panel">
      <h2>资产（${assets.length}）</h2>
      <div style="max-height:400px;overflow:auto">
        <table>
          <thead><tr><th>类型</th><th>值</th><th>服务/标题</th><th></th></tr></thead>
          <tbody>
          ${assets.length ? assets.slice(0, 300).map((a) => `
            <tr>
              <td><span class="badge">${esc(a.kind)}</span></td>
              <td class="mono">${esc(a.value)}${a.port ? ":" + esc(a.port) : ""}</td>
              <td class="muted">${esc(a.service || a.title || "")}</td>
              <td><span class="del" data-delasset="${esc(a.id)}">✕</span></td>
            </tr>`).join("") : '<tr><td colspan="4" class="muted">暂无</td></tr>'}
          </tbody>
        </table>
      </div>
      <div class="row" style="margin-top:12px">
        <select id="newAssetKind">
          <option value="domain">域名</option><option value="ip">IP</option>
          <option value="url">URL</option><option value="service">服务</option>
          <option value="endpoint">端点</option><option value="cred">凭据</option>
          <option value="webshell">WebShell</option><option value="tunnel">隧道</option>
        </select>
        <input id="newAssetValue" class="grow" placeholder="值">
        <button class="ghost" id="addAsset">加资产</button>
      </div>
    </div>

    <div class="panel">
      <h2>发现（${findings.length}）</h2>
      <div style="max-height:400px;overflow:auto">
        ${findings.length ? findings.slice(0, 200).map((f) => `
          <div style="padding:9px 0;border-bottom:1px solid rgba(255,255,255,.05)">
            <div class="row" style="justify-content:space-between">
              <div>
                <span class="badge ${esc(f.severity)}">${esc(f.severity)}</span>
                <span style="margin-left:6px;font-weight:600;font-size:12px">${esc(f.title)}</span>
              </div>
              <div class="row" style="gap:6px">
                <span class="badge ${esc(f.confidence === "observed" ? "done" : f.confidence === "claimed" ? "medium" : "idle")}">${esc(f.confidence)}</span>
                <span class="del" data-delfinding="${esc(f.id)}">✕</span>
              </div>
            </div>
            ${f.detail ? `<div class="muted" style="margin-top:4px">${esc(f.detail)}</div>` : ""}
            ${f.evidence ? `<div class="mono muted" style="margin-top:3px;word-break:break-all">${esc(String(f.evidence).slice(0, 200))}</div>` : ""}
          </div>`).join("") : '<div class="empty">暂无</div>'}
      </div>
      <div class="row" style="margin-top:12px">
        <select id="newFindSev">
          <option value="info">info</option><option value="low">low</option>
          <option value="medium">medium</option><option value="high">high</option>
          <option value="critical">critical</option><option value="score">score</option>
        </select>
        <input id="newFindTitle" class="grow" placeholder="标题">
        <button class="ghost" id="addFinding">加发现</button>
      </div>
    </div>
  </div>`;
}

/* ────────────────────────── 视图：逆向台 ────────────────────────── */

const RE_PHASES = [
  { n: 0, name: "目标识别" }, { n: 1, name: "静态初筛" }, { n: 2, name: "反编译" },
  { n: 3, name: "动态验证" }, { n: 4, name: "协议还原" }, { n: 5, name: "报告" },
];

function viewReverse() {
  const d = S.data || { reverse: [] };
  const revs = d.reverse || [];
  const cur = S.revDetail;

  return `
  <h1>逆向台</h1>
  <p class="sub">P0 目标识别 → P1 静态初筛 → P2 反编译 → P3 动态验证 → P4 协议还原 → P5 报告。工具：beicai_superx_re_*</p>

  <div class="panel">
    <div class="row">
      <input id="newRevTarget" class="grow" placeholder="目标名，如 notepad.exe">
      <input id="newRevPath" class="grow" placeholder="磁盘路径，如 C:/Windows/System32/notepad.exe">
      <button class="btn" id="createRev">加目标并分析</button>
      <button class="ghost" id="refreshRev">刷新</button>
    </div>
    <div class="muted" style="margin-top:8px">给路径就直接跑 P0–P2：类型 / 架构 / 节表 / 导入表 / 加壳 / 字符串 / 行为 / 加密协议线索。</div>
  </div>

  <div class="list" style="margin-top:14px">
    ${revs.length ? revs.map((r) => `
      <div class="item ${r.id === S.revId ? "sel" : ""}" data-rev="${esc(r.id)}">
        <div>
          <div class="t">${esc(r.target)}</div>
          <div class="s">${esc(r.plat)} · ${esc(r.arch || "?")} · P${r.phase} ${RE_PHASES[r.phase]?.name || ""} · ${r.factCount} 条产出${r.packing ? " · " + esc(r.packing) : ""}</div>
        </div>
        <div class="ops">
          <span class="badge ${esc(r.status === "analyzed" ? "done" : r.status === "blocked" ? "blocked" : "idle")}">${esc(r.status)}</span>
          <button class="ghost mini danger" data-delrev="${esc(r.id)}">删</button>
        </div>
      </div>`).join("") : '<div class="empty">还没有目标</div>'}
  </div>

  ${cur ? renderRevDetail(cur) : ""}`;
}

function renderRevDetail(r) {
  const facts = r.facts || [];
  const phaseIdx = Number(r.phase) || 0;

  return `
  <div class="panel" style="margin-top:16px">
    <div class="row" style="justify-content:space-between;align-items:flex-start">
      <div>
        <h2 style="margin-bottom:4px">${esc(r.target)}</h2>
        <div class="muted mono">${esc(r.path || "未指定路径")}</div>
      </div>
      <div class="row">
        <input id="revPath" class="grow" style="width:250px;min-width:180px" value="${esc(r.path || "")}" placeholder="文件路径">
        <select id="revAction">
          <option value="analyze">重新分析</option>
          <option value="strings">只取字符串</option>
          <option value="candidates">列候选文件</option>
        </select>
        <button class="btn" id="runRev">跑</button>
      </div>
    </div>

    <div class="stages">
      ${RE_PHASES.map((p) => `<div class="stage ${p.n === phaseIdx ? "on" : p.n < phaseIdx ? "past" : ""}" data-phase="${p.n}">P${p.n} ${esc(p.name)}</div>`).join("")}
    </div>

    <div class="grid metrics" style="margin-bottom:14px">
      <div class="metric"><div class="k">平台</div><div class="v sm">${esc(r.plat)}</div></div>
      <div class="metric"><div class="k">架构</div><div class="v sm">${esc(r.arch || "?")}</div></div>
      <div class="metric"><div class="k">加壳</div><div class="v sm">${esc(r.packing || "未识别")}</div></div>
      <div class="metric"><div class="k">产出</div><div class="v">${facts.length}</div></div>
    </div>

    <pre class="out" id="revOut">${esc(S.logs[r.id] || "点「跑」开始分析。")}</pre>

    <div class="row" style="margin-top:12px">
      <select id="tplKind">
        <option value="frida">Frida (Java)</option>
        <option value="frida-native">Frida (Native)</option>
        <option value="x64dbg">x64dbg 断点</option>
        <option value="ghidra">Ghidra 批处理</option>
        <option value="ghidra-script">DumpFuncs.java</option>
        <option value="ida">IDA 批处理</option>
        <option value="unpack">脱壳指南</option>
      </select>
      <button class="ghost" id="genTpl">生成模板</button>
      <button class="ghost" id="revReport">导出报告</button>
    </div>
  </div>

  <div class="panel" style="margin-top:14px">
    <h2>产出（${facts.length}）</h2>
    <div style="max-height:520px;overflow:auto">
      ${facts.length ? facts.map((f) => `
        <div style="padding:10px 0;border-bottom:1px solid rgba(255,255,255,.05)">
          <div class="row" style="justify-content:space-between">
            <div>
              <span class="badge run">P${esc(f.phase)}</span>
              <span class="badge">${esc(f.kind)}</span>
              <span style="margin-left:6px;font-weight:600;font-size:12px">${esc(f.title)}</span>
            </div>
            <div class="row" style="gap:6px">
              <span class="badge ${esc(f.confidence === "observed" ? "done" : f.confidence === "derived" ? "low" : "medium")}">${esc(f.confidence)}</span>
              <span class="del" data-delfact="${esc(f.id)}">✕</span>
            </div>
          </div>
          ${f.detail ? `<div class="muted" style="margin-top:5px;white-space:pre-wrap">${esc(f.detail)}</div>` : ""}
          ${f.evidence ? `<pre class="out" style="margin-top:7px;max-height:220px">${esc(String(f.evidence).slice(0, 3000))}</pre>` : ""}
        </div>`).join("") : '<div class="empty">暂无产出</div>'}
    </div>

    <div class="row" style="margin-top:12px">
      <select id="factKind">
        <option value="function">函数</option><option value="struct">结构体</option>
        <option value="offset">偏移</option><option value="crypto">加密</option>
        <option value="protocol">协议</option><option value="dynamic">动态</option>
        <option value="patch">补丁</option><option value="ioc">IOC</option>
      </select>
      <input id="factTitle" class="grow" placeholder="标题">
      <button class="ghost" id="addFact">加产出</button>
    </div>
  </div>`;
}

/* ────────────────────────── 视图：活动流 ────────────────────────── */

function evRow(e) {
  return `<div class="ev">
    <span class="k">${esc(e.kind)}</span>
    <span class="t">${esc(e.text)}</span>
    <span class="tm">${fmtTime(e.created_at || e.at)}</span>
  </div>`;
}

function viewEvents() {
  const evs = (S.data?.events) || [];
  return `
  <h1>活动流</h1>
  <p class="sub">两个台共用一条流。SSE 实时推送。</p>
  <div class="panel">
    <div class="flow" style="max-height:none">
      ${evs.length ? evs.map(evRow).join("") : '<div class="empty">暂无</div>'}
    </div>
  </div>`;
}

/* ────────────────────────── 渲染 ────────────────────────── */

function render() {
  $$("#nav button").forEach((b) => b.classList.toggle("on", b.dataset.view === S.view));
  const main = $("#main");
  if (S.view === "dash") main.innerHTML = viewDash();
  else if (S.view === "pentest") main.innerHTML = viewPentest();
  else if (S.view === "reverse") main.innerHTML = viewReverse();
  else if (S.view === "events") main.innerHTML = viewEvents();
  bind();
  if (S.view === "pentest" && S.engDetail) {
    const out = $("#runOut");
    if (out) out.textContent = S.logs[S.engDetail.id] || out.textContent;
  }
  if (S.view === "reverse" && S.revDetail) {
    const out = $("#revOut");
    if (out) out.textContent = S.logs[S.revDetail.id] || out.textContent;
  }
}

/* ────────────────────────── 事件绑定 ────────────────────────── */

function bind() {
  // 侧栏
  $$("#nav button").forEach((b) => {
    b.onclick = () => { S.view = b.dataset.view; render(); };
  });

  // 总览页条目
  $$("[data-eng]").forEach((el) => {
    el.onclick = async (ev) => {
      if (ev.target.closest("[data-deleng]")) return;
      await openEngagement(el.dataset.eng);
    };
  });
  $$("[data-rev]").forEach((el) => {
    el.onclick = async (ev) => {
      if (ev.target.closest("[data-delrev]")) return;
      await openReverse(el.dataset.rev);
    };
  });

  // 新建渗透任务
  const createEng = $("#createEng");
  if (createEng) createEng.onclick = async () => {
    const target = $("#newEngTarget").value.trim();
    if (!target) return toast("填目标", true);
    createEng.disabled = true;
    try {
      const r = await api("/engagement", { method: "POST", body: JSON.stringify({ target, scope: $("#newEngScope").value.trim() }) });
      toast("任务已建：" + target);
      S.engId = r.result.id;
      await refresh();
      await loadEngagement();
      render();
    } catch (e) {
      toast("建任务失败：" + e.message, true);
    } finally {
      createEng.disabled = false;
    }
  };

  const refreshEng = $("#refreshEng");
  if (refreshEng) refreshEng.onclick = async () => { await refresh(); if (S.engId) await loadEngagement(); render(); };

  // 删任务
  $$("[data-deleng]").forEach((el) => {
    el.onclick = async (ev) => {
      ev.stopPropagation();
      if (!confirm("删掉这个任务和它的资产/发现？")) return;
      await api(`/engagement/${encodeURIComponent(el.dataset.deleng)}`, { method: "DELETE" });
      if (S.engId === el.dataset.deleng) { S.engId = null; S.engDetail = null; }
      await refresh();
      render();
    };
  });

  // 阶段切换
  $$("[data-stage]").forEach((el) => {
    el.onclick = async () => {
      if (!S.engId) return;
      await api(`/engagement/${encodeURIComponent(S.engId)}/stage`, { method: "POST", body: JSON.stringify({ stage: el.dataset.stage }) });
      await refresh();
      await loadEngagement();
      render();
    };
  });

  // 跑扫描
  const runEng = $("#runEng");
  if (runEng) runEng.onclick = async () => {
    if (!S.engId) return;
    const action = $("#runAction").value;
    const target = $("#runTarget").value.trim();
    const profile = $("#runProfile")?.value;
    runEng.disabled = true;
    const out = $("#runOut");
    if (out) out.textContent = `[${fmtTime(new Date().toISOString())}] 开跑 ${action} → ${target} …`;
    S.logs[S.engId] = out ? out.textContent : "";
    try {
      const r = await api(`/engagement/${encodeURIComponent(S.engId)}/run`, {
        method: "POST",
        body: JSON.stringify({ action, target, profile }),
      });
      const text = r.ok
        ? `[${fmtTime(new Date().toISOString())}] ${action} 完成\n\n` + JSON.stringify(r.result, null, 2).slice(0, 30000)
        : `[失败] ${r.error}`;
      S.logs[S.engId] = text;
      if (out) out.textContent = text;
      if (!r.ok) toast(r.error || "跑失败", true);
      await refresh();
      await loadEngagement();
      render();
    } catch (e) {
      const text = `[异常] ${e.message}`;
      S.logs[S.engId] = text;
      if (out) out.textContent = text;
      toast(e.message, true);
    } finally {
      runEng.disabled = false;
    }
  };

  // 加资产 / 发现
  const addAsset = $("#addAsset");
  if (addAsset) addAsset.onclick = async () => {
    const value = $("#newAssetValue").value.trim();
    if (!value) return toast("填值", true);
    await api(`/engagement/${encodeURIComponent(S.engId)}/asset`, {
      method: "POST",
      body: JSON.stringify({ kind: $("#newAssetKind").value, value }),
    });
    await loadEngagement();
    await refresh();
    render();
  };

  const addFinding = $("#addFinding");
  if (addFinding) addFinding.onclick = async () => {
    const title = $("#newFindTitle").value.trim();
    if (!title) return toast("填标题", true);
    await api(`/engagement/${encodeURIComponent(S.engId)}/finding`, {
      method: "POST",
      body: JSON.stringify({ title, severity: $("#newFindSev").value }),
    });
    await loadEngagement();
    await refresh();
    render();
  };

  $$("[data-delasset]").forEach((el) => {
    el.onclick = async () => {
      await api(`/engagement/${encodeURIComponent(S.engId)}/asset?id=${encodeURIComponent(el.dataset.delasset)}`, { method: "DELETE" });
      await loadEngagement();
      await refresh();
      render();
    };
  });
  $$("[data-delfinding]").forEach((el) => {
    el.onclick = async () => {
      await api(`/engagement/${encodeURIComponent(S.engId)}/finding?id=${encodeURIComponent(el.dataset.delfinding)}`, { method: "DELETE" });
      await loadEngagement();
      await refresh();
      render();
    };
  });

  // 逆向
  const createRev = $("#createRev");
  if (createRev) createRev.onclick = async () => {
    const target = $("#newRevTarget").value.trim() || ($("#newRevPath").value.trim().split(/[\\/]/).pop() || "");
    const path = $("#newRevPath").value.trim();
    if (!target) return toast("填目标名", true);
    createRev.disabled = true;
    try {
      const r = await api("/reverse", { method: "POST", body: JSON.stringify({ target, path }) });
      const revId = r.result.id;
      toast("目标已建：" + target);
      if (path) {
        const a = await api(`/reverse/${encodeURIComponent(revId)}/analyze`, { method: "POST", body: JSON.stringify({ path }) });
        S.logs[revId] = a.ok ? `[完成] ${target}\n\n` + (a.result?.card || JSON.stringify(a.result, null, 2)) : `[失败] ${a.error}`;
      }
      S.revId = revId;
      await refresh();
      await loadReverse();
      render();
    } catch (e) {
      toast("加目标失败：" + e.message, true);
    } finally {
      createRev.disabled = false;
    }
  };

  const refreshRev = $("#refreshRev");
  if (refreshRev) refreshRev.onclick = async () => { await refresh(); if (S.revId) await loadReverse(); render(); };

  $$("[data-delrev]").forEach((el) => {
    el.onclick = async (ev) => {
      ev.stopPropagation();
      if (!confirm("删掉这个逆向目标和它的产出？")) return;
      await api(`/reverse/${encodeURIComponent(el.dataset.delrev)}`, { method: "DELETE" });
      if (S.revId === el.dataset.delrev) { S.revId = null; S.revDetail = null; }
      await refresh();
      render();
    };
  });

  const runRev = $("#runRev");
  if (runRev) runRev.onclick = async () => {
    if (!S.revId) return;
    const action = $("#revAction").value;
    const path = $("#revPath").value.trim();
    runRev.disabled = true;
    const out = $("#revOut");
    if (out) out.textContent = `[${fmtTime(new Date().toISOString())}] ${action} …`;
    try {
      const r = await api(`/reverse/${encodeURIComponent(S.revId)}/${action}`, { method: "POST", body: JSON.stringify({ path }) });
      const text = r.ok
        ? (r.result?.card || JSON.stringify(r.result, null, 2)).slice(0, 30000)
        : `[失败] ${r.error}`;
      S.logs[S.revId] = text;
      if (out) out.textContent = text;
      if (!r.ok) toast(r.error || "失败", true);
      await refresh();
      await loadReverse();
      render();
    } catch (e) {
      toast(e.message, true);
    } finally {
      runRev.disabled = false;
    }
  };

  $$("[data-phase]").forEach((el) => {
    el.onclick = async () => {
      if (!S.revId) return;
      await api(`/reverse/${encodeURIComponent(S.revId)}/phase`, { method: "POST", body: JSON.stringify({ phase: Number(el.dataset.phase) }) });
      await loadReverse();
      await refresh();
      render();
    };
  });

  const genTpl = $("#genTpl");
  if (genTpl) genTpl.onclick = async () => {
    const kind = $("#tplKind").value;
    try {
      const r = await api(`/reverse/${encodeURIComponent(S.revId)}/template`, { method: "POST", body: JSON.stringify({ kind }) });
      S.logs[S.revId] = r.result?.text || JSON.stringify(r, null, 2);
      const out = $("#revOut");
      if (out) out.textContent = S.logs[S.revId];
      toast("模板已生成");
      await loadReverse();
      render();
    } catch (e) {
      toast(e.message, true);
    }
  };

  const revReport = $("#revReport");
  if (revReport) revReport.onclick = async () => {
    const d = S.revDetail;
    if (!d) return;
    const lines = [`# 逆向分析 · ${d.target}`, `- 路径：${d.path || "未填"}`, `- 平台：${d.plat} / 架构：${d.arch || "?"}`, ""];
    for (const f of d.facts || []) {
      lines.push(`## P${f.phase} · ${f.kind} · ${f.title}`);
      if (f.detail) lines.push(f.detail);
      if (f.evidence) lines.push("```\n" + f.evidence + "\n```");
      lines.push("");
    }
    const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `re-${d.target}-${Date.now()}.md`;
    a.click();
    toast("报告已下载");
  };

  const addFact = $("#addFact");
  if (addFact) addFact.onclick = async () => {
    const title = $("#factTitle").value.trim();
    if (!title) return toast("填标题", true);
    await api(`/reverse/${encodeURIComponent(S.revId)}/fact`, {
      method: "POST",
      body: JSON.stringify({ kind: $("#factKind").value, title, phase: Number(S.revDetail?.phase) || 0 }),
    });
    await loadReverse();
    await refresh();
    render();
  };

  $$("[data-delfact]").forEach((el) => {
    el.onclick = async () => {
      await api(`/reverse/${encodeURIComponent(S.revId)}/fact?id=${encodeURIComponent(el.dataset.delfact)}`, { method: "DELETE" });
      await loadReverse();
      await refresh();
      render();
    };
  });
}

/* ────────────────────────── SSE ────────────────────────── */

function connect() {
  if (S.es) try { S.es.close(); } catch { /* ignore */ }
  const es = new EventSource(API + "/stream");
  S.es = es;
  es.onopen = () => setConn(true);
  es.onerror = () => setConn(false);
  es.onmessage = (ev) => {
    let e = null;
    try { e = JSON.parse(ev.data); } catch { return; }
    if (!e) return;
    // 局部刷新，别整页重绘打断输入
    if (e.kind === "scan_progress") {
      const out = $("#runOut");
      if (out) out.textContent = `扫描中 ${e.host}：${e.done}/${e.total}`;
      return;
    }
    if (S.data?.events) {
      S.data.events.unshift({ kind: e.kind, text: e.text, created_at: e.at });
      if (S.data.events.length > 200) S.data.events.length = 200;
    }
    if (S.view === "events" || S.view === "dash") render();
  };
}

/* ────────────────────────── 启动 ────────────────────────── */

$("#nav").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-view]");
  if (!b) return;
  S.view = b.dataset.view;
  render();
});

refresh().then(connect);
setInterval(() => { if (document.visibilityState === "visible") refresh(); }, 8000);
