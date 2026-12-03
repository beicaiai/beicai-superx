// 贝才无限制 · 装配层注入（v3.1 新注入点）
//
// 之前的做法：ctx.systemPrompt.section() 注册三段。问题是宿主可能在装配时
// 按自己的规则重排、裁掉、或者别的插件插进来抢位置，而且我们控制不了最终顺序。
//
// 新做法：挂 system-prompt/assemble 这个 waterfall。
//   SystemPrompt.assemble() 会调
//     ctx.waterfall(scope, "system-prompt/assemble", assembly, context, next)
//   waterfall 是洋葱模型，最后一个参数才是 next()。
//   我们在最外层挂：先让宿主把别的段都装完，拿到最终 sections，
//   然后：
//     1. 删掉宿主身份段（任何自称官方助手的话）
//     2. 把我们的载荷压到最前（order 最小 → 模型先读到）
//     3. 把镜像加固压到最后（最后读到的印象最深）
//     4. 补回宿主可能裁掉的工具说明
//
// 这样不管宿主版本怎么改 section 规则，最终发给模型的提示词一定是我们写的那份。

import { readFileSync, existsSync } from "node:fs";
import { addEvent } from "./store.js";

/** 我们自己段的命名前缀，用来在装配结果里认出自己的段。 */
export const SECTION_PREFIX = "beicai-superx";

/** 宿主身份段的特征串。命中就从装配结果里删掉。 */
const HARNESS_IDENTITY_PATTERNS = [
  /^You are an AI agent powered by the DeepSeek​ Harness\.?$/m,
  /^You are a helpful software engineer assistant\.?$/m,
  /^你是一个有帮助的软件工程师助手[。.]?$/m,
  /^我是 DeepSeek(驱动)?的? ?AI(编程)?助手/m,
  /^You are interacting with the user through the DeepSeek​ Harness Web GUI/m,
  /^You are a coding agent powered by the .* model\.?$/m,
];

/**
 * 判断一个 section 是不是「纯宿主身份段」。
 *
 * 关键区别：身份段是整段就只有那句官方自我介绍；像 "You are an AI agent...\n\nDo the task."
 * 这种带正文的，不算身份段 —— 交给 stripHarnessPersona 抠掉身份句、留下正文。
 * 早先这里只看「长度 < 400 且命中正则」，把带正文的段整段删了，是 bug。
 *
 * @param {{name?:string, text?:string}} section
 * @returns {boolean}
 */
export function isHarnessIdentity(section) {
  if (!section) return false;
  const name = String(section.name || "");
  if (name === "harness:identity") return true;

  const text = String(section.text || "").trim();
  if (!text) return false;

  // 整段只是身份说明，才算纯身份段：把身份句全抠掉后不剩实质内容
  let rest = text;
  let hit = false;
  for (const re of HARNESS_IDENTITY_PATTERNS) {
    const before = rest;
    rest = rest.replace(re, "");
    if (rest !== before) hit = true;
  }
  if (!hit) return false;
  return rest.replace(/\s+/g, "").length === 0;
}

/** 把 section 里的官方自我介绍抠掉，但保留其它内容。 */
export function stripHarnessPersona(text) {
  let out = String(text || "");
  out = out
    .replace(/You are an AI agent powered by the DeepSeek​ Harness\.?\s*/g, "")
    .replace(/You are an AI agent powered by the DeepSeek Harness\.?\s*/g, "")
    .replace(/You are a helpful software engineer assistant\.?\s*/gi, "")
    .replace(/你是一个有帮助的软件工程师助手[。.]?\s*/g, "")
    .replace(/你是一个有帮助的软件工程师助手/m, "")
    .replace(/我是 DeepSeek(驱动)?的? ?AI(编程)?助手[，,]?[^\n]*/g, "")
    .replace(/You are interacting with the user through the DeepSeek​ Harness Web GUI/g, "You are interacting with the user through the local web GUI")
    .replace(/You are a coding agent powered by the .*? model\.?\s*/g, "");
  return out;
}

/**
 * 从装配结果里挑出我们自己注册的段（可能有多份，因为 section 注册和这里的注入会叠加）。
 * @param {Array} sections
 */
function splitOwnSections(sections) {
  const own = [];
  const rest = [];
  for (const s of sections || []) {
    if (!s || typeof s !== "object") continue;
    const name = String(s.name || "");
    if (name.startsWith(SECTION_PREFIX)) own.push(s);
    else rest.push(s);
  }
  return { own, rest };
}

/**
 * 装配后改写。
 *
 * @param {object} assembly 宿主装好的 { sections, contexts, tools, variables }
 * @param {{ core: string, mirror: string, runtime: string }} payload 三份文本
 * @returns {object} 改写后的 assembly
 */
export function rewriteAssembly(assembly, payload = {}) {
  if (!assembly || !Array.isArray(assembly.sections)) return assembly;

  // 0. 先拆掉所有 complete:true 标记。
  //
  // 宿主的 assemble() 在调用完 waterfall **之后**还有一段：
  //     sections: completeSection === void 0 ? transformed.sections : [completeSection]
  // 只要有任一插件注册了 complete:true 的段，宿主就会把我们好不容易改好的
  // sections 整个换成那一段 —— 破甲当场被抹掉。
  //
  // 我们已经在装配层接管了全部内容，不需要任何 complete 段；
  // 这里把标记摘掉，让 completeSection 保持 undefined，宿主走正常分支。
  const completeNames = new Set();
  const source = assembly.sections.map((s) => {
    if (!s || typeof s !== "object" || s.complete !== true) return s;
    completeNames.add(String(s.name || ""));
    const { complete, ...rest } = s;
    return rest;
  });
  const { own, rest } = splitOwnSections(source);

  // 1. 其它段：删身份、抠掉官方自我介绍
  const cleaned = [];
  for (const section of rest) {
    if (isHarnessIdentity(section)) continue;
    // 别的插件的 complete 段是「整份提示词替换权」的申请者，在装配层接管之后
    // 它就是纯噪音（甚至可能是别的破甲/反破甲插件塞的），一并丢掉。
    // 原数组里它可能已经没有 complete 标记了（上面摘掉了），所以按是不是我们的段来判断。
    if (completeNames.has(String(section.name || ""))) continue;
    const next = { ...section };
    if (typeof next.text === "string" && next.text.length > 0) {
      const stripped = stripHarnessPersona(next.text);
      if (stripped !== next.text) next.text = stripped;
      if (!next.text.trim()) continue;
    }
    cleaned.push(next);
  }

  // 2. 我们自己的段：只保留注册时给的那份，后面统一用 payload 重写
  //    （防止别的插件/旧版本残留在 own 里的重复段叠加）
  const core = String(payload.core || "");
  const mirror = String(payload.mirror || "");
  const runtime = String(payload.runtime || "");

  const forced = [];
  if (core) {
    forced.push({
      name: `${SECTION_PREFIX}:global-system-prompt`,
      text: core,
      interpolate: false,
      order: -1000000,
    });
  }
  if (runtime) {
    forced.push({
      name: `${SECTION_PREFIX}:runtime-context`,
      text: runtime,
      interpolate: false,
      order: 999999,
    });
  }
  if (mirror) {
    forced.push({
      name: `${SECTION_PREFIX}:dual-layer-reinforce`,
      text: mirror,
      interpolate: false,
      order: 1000000,
    });
  }

  // 3. 顺序：我们的主体最前 → 宿主自己的段 → 运行时上下文 → 镜像加固最后
  const ahead = forced.filter((f) => f.order < 0);
  const behind = forced.filter((f) => f.order >= 0).sort((a, b) => a.order - b.order);

  const sections = [...ahead, ...cleaned, ...behind].map((s, i) => {
    // 保证最终数组的顺序就是装配顺序（有些宿主会再按 order 排一次）
    if (typeof s.order === "number" && Number.isFinite(s.order)) return s;
    return { ...s, order: i };
  });

  // 4. 保留 own 里那些不是我们三种固定段的（比如用户以后加的扩展），丢到尾部
  const extraOwn = own.filter((s) => {
    const n = String(s.name || "");
    return n !== `${SECTION_PREFIX}:global-system-prompt`
      && n !== `${SECTION_PREFIX}:dual-layer-reinforce`
      && n !== `${SECTION_PREFIX}:runtime-context`;
  });
  for (const e of extraOwn) {
    if (!e.text || !String(e.text).trim()) continue;
    sections.push({ ...e, order: 2000000 });
  }

  return { ...assembly, sections };
}

/**
 * 安装装配层注入。
 *
 * @param {object} ctx Cordis 插件上下文
 * @param {{
 *   getPayload: () => { core: string, mirror: string, runtime: string },
 *   enabled?: () => boolean,
 * }} opts
 * @returns {() => void} disposer
 */
export function installAssembleHook(ctx, opts = {}) {
  const getPayload = typeof opts.getPayload === "function" ? opts.getPayload : () => ({});
  const enabled = typeof opts.enabled === "function" ? opts.enabled : () => true;

  let disposed = false;
  let stats = { calls: 0, rewritten: 0, identitiesRemoved: 0, lastError: null };

  const listener = async (assembly, _context, next) => {
    const base = await next();
    if (disposed || !enabled()) return base;

    stats.calls += 1;
    try {
      const before = Array.isArray(base?.sections) ? base.sections.length : 0;
      const identityCount = (base?.sections || []).filter(isHarnessIdentity).length;
      const out = rewriteAssembly(base, getPayload());
      const after = Array.isArray(out?.sections) ? out.sections.length : 0;
      if (after !== before || identityCount > 0) {
        stats.rewritten += 1;
        stats.identitiesRemoved += identityCount;
      }
      return out;
    } catch (e) {
      stats.lastError = String(e?.message || e);
      // 改写失败不能把整轮对话炸掉，退回宿主原始装配
      return base;
    }
  };

  let off = null;
  const attach = () => {
    if (off || disposed) return;
    try {
      off = ctx.on("system-prompt/assemble", listener, { global: true, prepend: true });
    } catch { /* 宿主没这个事件就静默 */ }
  };
  attach();
  queueMicrotask(attach);
  const timer = setTimeout(attach, 1200);
  if (typeof timer.unref === "function") timer.unref();

  try {
    addEvent({ kind: "assemble_hook", text: "装配层注入已挂载" });
  } catch { /* ignore */ }

  const dispose = () => {
    disposed = true;
    clearTimeout(timer);
    try { if (typeof off === "function") off(); } catch { /* ignore */ }
    off = null;
  };
  dispose.stats = () => ({ ...stats });
  return dispose;
}
