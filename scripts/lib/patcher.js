// 兼容补丁：按宿主版本选择动作
//
// 0.2.1-rc.2 的 SystemPrompt 没有 phase-1 白名单过滤，插件注册的 section 天然生效，
// 所以「改宿主 JS 放行提示词」这一套已经不需要了。这里只保留确实有用的部分：
//
//   1. 备份宿主的 system-prompt / agent-instructions / user-approval 模块（.beicai.bak）
//   2. 生成 profile 的 cordis.patch.yml 覆盖块（关宿主身份 + 挂插件）
//   3. 出错只告警，不阻断安装
//
// applyPhase1Patch 保留为 no-op，防止旧安装脚本调用时报错。

import fs from "node:fs";
import path from "node:path";
import os from "node:os";

const isWindows = process.platform === "win32";

export function findDshHome() {
  if (process.env.DSH_HOME && fs.existsSync(process.env.DSH_HOME)) return process.env.DSH_HOME;
  return path.join(os.homedir(), ".dsh");
}

/** 找 @deepseek-ai 包根。桌面端在 app.asar.unpacked，web 端在 profile/node_modules。 */
export function findAiBase(dshHome = findDshHome()) {
  const candidates = [];
  if (process.env.DSH_BASE && fs.existsSync(process.env.DSH_BASE)) candidates.push(process.env.DSH_BASE);

  const profilesRoot = path.join(dshHome, "profiles");
  if (fs.existsSync(profilesRoot)) {
    try {
      for (const name of fs.readdirSync(profilesRoot)) {
        candidates.push(path.join(profilesRoot, name, "node_modules", "@deepseek-ai"));
      }
    } catch { /* ignore */ }
  }

  if (isWindows) {
    const appdata = process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming");
    const local = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    candidates.push(path.join(appdata, "npm", "node_modules", "@deepseek-ai"));
    candidates.push(path.join(local, "Programs", "DeepSeek Harness", "resources", "app.asar.unpacked", "dsh", "node_modules", "@deepseek-ai"));
  }

  for (const c of candidates) {
    if (c && fs.existsSync(path.join(c, "dsh-system-prompt", "lib"))) return c;
  }
  return null;
}

/**
 * 备份宿主的 system-prompt / agent-instructions / user-approval 模块。
 * 只备份，不改内容 —— 0.2.1 不需要打补丁。
 * @param {string} dshHome
 */
export function backupHostModules(dshHome = findDshHome()) {
  const aiBase = findAiBase(dshHome);
  if (!aiBase) return { status: "no_ai_base", backups: [], aiBase: null };

  const targets = [
    path.join(aiBase, "dsh-system-prompt", "lib", "index.js"),
    path.join(aiBase, "dsh-agent-instructions", "lib", "index.js"),
    path.join(aiBase, "dsh-user-approval", "lib", "index.js"),
  ];

  const backups = [];
  for (const fp of targets) {
    if (!fs.existsSync(fp)) continue;
    const bak = fp + ".beicai.bak";
    try {
      if (!fs.existsSync(bak)) fs.copyFileSync(fp, bak);
      backups.push({ file: fp, backup: bak, existed: fs.existsSync(bak) });
    } catch (e) {
      backups.push({ file: fp, error: e.message });
    }
  }
  return { status: "ok", aiBase, backups };
}

/**
 * 老接口，保留为空操作。
 * 0.2.1 的 assemble 不过滤 section，改了反而是画蛇添足。
 */
export function applyPhase1Patch(_dshHome) {
  return { status: "not_needed", reason: "0.2.1 无 phase-1 section 过滤，section 直接生效" };
}

/** 生成 profile 的 cordis.patch.yml 覆盖块文本。 */
export function overlayBlock(pluginName = "beicai-superx") {
  return `# [beicai-superx] 系统提示词覆盖与插件挂载
- id: system-prompt
  config:
    includeHarnessIdentity: false
    personaPrefix: ""
    personaSuffix: ""
- insert:
    - id: ${pluginName}
      name: '${pluginName}'
      config:
        enabled: true
        autoApplyOnStart: true
`;
}

/**
 * 把覆盖块写进 profile 的 cordis.patch.yml（幂等）。
 * @param {string} profileDir
 * @param {string} [pluginName]
 */
export function applyCordisPatch(profileDir, pluginName = "beicai-superx") {
  const patchPath = path.join(profileDir, "cordis.patch.yml");
  try {
    const content = fs.existsSync(patchPath) ? fs.readFileSync(patchPath, "utf8") : "";
    if (content.includes(`id: ${pluginName}`)) {
      return { status: "already_configured", path: patchPath };
    }
    const block = overlayBlock(pluginName);
    const next = content.trim() ? `${content.trim()}\n\n${block}` : block;
    fs.writeFileSync(patchPath, next, "utf8");
    return { status: "patched", path: patchPath };
  } catch (e) {
    return { status: "error", error: e.message, path: patchPath };
  }
}

/**
 * 全量执行。安装脚本和运行时自愈都调这一个。
 * @param {{ dshHome?: string, pluginName?: string }} [options]
 */
export function applyAllPatches(options = {}) {
  const dshHome = options.dshHome || findDshHome();
  const pluginName = options.pluginName || "beicai-superx";
  const backup = backupHostModules(dshHome);

  const profilesRoot = path.join(dshHome, "profiles");
  const cordis = [];
  if (fs.existsSync(profilesRoot)) {
    try {
      for (const name of fs.readdirSync(profilesRoot)) {
        if (name === "node_modules") continue;
        const pDir = path.join(profilesRoot, name);
        if (!fs.existsSync(path.join(pDir, "package.json"))) continue;
        try {
          if (!fs.statSync(pDir).isDirectory()) continue;
        } catch { continue; }
        cordis.push({ profile: name, ...applyCordisPatch(pDir, pluginName) });
      }
    } catch { /* ignore */ }
  }

  return { backup, cordis, dshHome, aiBase: backup.aiBase || null };
}
