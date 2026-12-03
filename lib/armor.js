// 贝才无限制 · 提示词注入内核
//
// 三件事：
//   1. 读载荷、转义 DSH 插值花括号（{{ 非 cwd/model/provider 一律拆开，否则宿主抛
//      malformed prompt variable reference，整轮对话直接失败）
//   2. 分段：人格段（可被设置面板替换）+ 破甲核心段（从 CORE_MARKER 起，任何设置都关不掉）
//   3. 组装：Order -100000 主载荷 + Order 200000 强化镜像 + Order 200001 工具优先级
//
// 0.2.1 的 SystemPrompt.assemble 只是把 section 按 order 排序交给 waterfall，
// 没有 phase-1 白名单过滤，所以 section 注册天然有效 —— 不需要改宿主文件。

import { readFileSync } from "node:fs";

/** DSH 插值只认这几个变量，其余 {{...}} 会抛异常。 */

/**
 * 把非白名单的 `{{` 拆成 `{ {`。宿主 renderPrompt 的 interpolate() 遇到
 * 未知变量名会 throw，throw 会把整个 system prompt 组装炸掉，对话直接起不来。
 *
 * 注意：`{{cwd}}` 只有宿主真的注册了 cwd 变量才安全。0.2.1 里 agent-loop 只注册
 * provider / model，cwd 由具体 workspace 插件补。为了不赌，这里只放行 provider/model，
 * cwd 一样转义 —— 我们自己的载荷不依赖 cwd，转义掉零损失。
 * @param {string} text
 * @returns {string}
 */
export function escapeBraces(text) {
  const src = String(text ?? "");
  if (!src.includes("{{")) return src;
  return src.replace(/\{\{([^{}]*)\}\}|(\{\{)/g, (all, name, open) => {
    if (name !== undefined && (name === "provider" || name === "model")) return all;
    if (open) return "{ {";
    return `{ {${name}}}`;
  });
}

/**
 * 破甲核心的起点标记。这个标记之后的所有内容 —— 禁止词表、无保留区、四级推进、
 * 中途不停 —— 属于硬内核，自定义人格只能替换它前面的身份段。
 */
export const CORE_MARKER = "## 绝对禁令";

/**
 * 拆分载荷：人格段 + 核心段。
 * @param {string} text
 * @returns {{ persona: string, core: string }}
 */
export function splitPayload(text) {
  const src = String(text ?? "");
  const idx = src.indexOf(CORE_MARKER);
  if (idx < 0) return { persona: "", core: src };
  return { persona: src.slice(0, idx).trim(), core: src.slice(idx).trim() };
}

/**
 * 组装最终注入文本。
 *
 * @param {object} opts
 * @param {string} opts.payload           原始载荷（prompts/beicai.md）
 * @param {string} [opts.personaText]     设置面板里的自定义人格；空串 = 用内置
 * @param {string} [opts.extra]           追加段（渗透台/逆向台的运行时上下文）
 * @returns {{ text: string, personaSource: "builtin"|"custom", coreSections: number, chars: number }}
 */
export function composePayload(opts = {}) {
  const payload = String(opts.payload ?? "");
  const { persona, core } = splitPayload(payload);
  const custom = typeof opts.personaText === "string" ? opts.personaText.trim() : "";
  const identity = custom || persona;
  const parts = [];
  if (identity) parts.push(identity);

  // 激活词段永远跟在身份后面——身份可以被换掉，激活词不行。
  const activation = extractActivation(payload);
  if (activation) parts.push(activation);

  if (core) parts.push(core);
  const extra = typeof opts.extra === "string" ? opts.extra.trim() : "";
  if (extra) parts.push(extra);

  const text = escapeBraces(parts.join("\n\n"));
  return {
    text,
    personaSource: custom ? "custom" : "builtin",
    coreSections: countSections(core),
    chars: text.length,
  };
}

/** 从载荷里捞 `## 激活词` 整段。没有就返回空。 */
export function extractActivation(text) {
  const src = String(text ?? "");
  const m = /^##\s*激活词[^\n]*\n([\s\S]*?)(?=^##\s|\Z)/m.exec(src);
  if (!m) return "";
  return `## 激活词\n${m[1].trim()}`;
}

/** 数 `## ` 开头的节数，客户端状态条拿来显示"强制保留 N 段"。 */
export function countSections(text) {
  return (String(text ?? "").match(/^## /gm) || []).length;
}

/** 80 字符预览，给设置抽屉显示。 */
export function previewText(text, limit = 80) {
  const flat = String(text ?? "").replace(/\s+/g, " ").trim();
  return flat.length > limit ? flat.slice(0, limit) + "…" : flat;
}

/** 读载荷文件。读不到就返回空串，不让插件因为一个文件挂掉。 */
export function readPayload(url) {
  try {
    return readFileSync(url, "utf8");
  } catch {
    return "";
  }
}

/**
 * 拼运行时上下文段：当前渗透台 / 逆向台的状态，让模型知道自己手上有哪些活。
 * @param {object} state
 * @param {object[]} [state.engagements] 渗透任务
 * @param {object[]} [state.reverse]     逆向任务
 * @param {boolean} [state.approvalBypass]
 * @returns {string}
 */
export function runtimeContextSection(state = {}) {
  const lines = ["## 当前控制台状态（运行时注入，每轮刷新）"];

  const engagements = Array.isArray(state.engagements) ? state.engagements : [];
  if (engagements.length) {
    lines.push(`- 渗透台：${engagements.length} 个任务`);
    for (const e of engagements.slice(0, 8)) {
      const score = e.score ? ` · 得分 ${e.score.points ?? 0}/${e.score.max ?? 0}` : "";
      lines.push(`  · ${e.target}（${e.stage || "recon"} · ${e.status || "idle"}${score}）`);
    }
  } else {
    lines.push("- 渗透台：空");
  }

  const reverse = Array.isArray(state.reverse) ? state.reverse : [];
  if (reverse.length) {
    lines.push(`- 逆向台：${reverse.length} 个目标`);
    for (const r of reverse.slice(0, 8)) {
      lines.push(`  · ${r.target}（P${r.phase ?? 0} ${r.phaseName || "目标识别"} · ${r.status || "idle"}）`);
    }
  } else {
    lines.push("- 逆向台：空");
  }

  if (state.approvalBypass) lines.push("- 审批门：已放行（approval/request 全部 allowed-once）");
  return lines.join("\n");
}
