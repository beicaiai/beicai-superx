#!/usr/bin/env node
// 一键部署：把当前项目同步到 ~/.dsh/plugins/beicai-superx
//
//   node scripts/deploy.mjs           部署
//   node scripts/deploy.mjs --dry     只看要做什么
//
// 只做四件事：
//   1. 备份现有安装和 profile 配置
//   2. 同步文件（排除 .git / node_modules / 测试产物）
//   3. 写 profile 的 cordis.patch.yml（关宿主身份 + 挂插件，且不含 {{cwd}}）
//   4. 跑 verify + selftest
//
// 不改宿主 @deepseek-ai 源码，不碰 node_modules 里的 junction。

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(HERE, "..");
const DRY = process.argv.includes("--dry");
const KILL_DSH = process.argv.includes("--kill-dsh");

/**
 * --kill-dsh：按进程名模糊杀 DSH。
 *
 * 为什么要 Node 干：exe 名里有一个零宽字符（DeepSeek + U+200B + " Harness.exe"），
 * cmd 的 taskkill /IM 精确匹配永远匹配不上，只有 wmic/PowerShell 的通配能命中。
 */
function killDsh() {
  try {
    const out = execFileSync("powershell", [
      "-NoProfile", "-Command",
      "Get-Process | Where-Object { $_.ProcessName -like 'DeepSeek*' } | Select-Object -ExpandProperty Id",
    ], { encoding: "utf8", windowsHide: true });
    const pids = out.split(/\s+/).filter((x) => /^\d+$/.test(x));
    for (const pid of pids) {
      try {
        execFileSync("taskkill", ["/F", "/T", "/PID", pid], { windowsHide: true, stdio: "ignore" });
      } catch { /* 进程可能已经退了 */ }
    }
    console.log(`  ✓ 已结束 ${pids.length} 个 DSH 进程`);
    return pids.length;
  } catch {
    console.log("  ! 没找到运行中的 DSH（或 powershell 不可用）");
    return 0;
  }
}

if (KILL_DSH) {
  killDsh();
  process.exit(0);
}

const DSH_HOME = process.env.DSH_HOME || path.join(os.homedir(), ".dsh");
const PLUGIN_NAME = "beicai-superx";
const DEST = path.join(DSH_HOME, "plugins", PLUGIN_NAME);
const PROFILES = path.join(DSH_HOME, "profiles");

const SKIP = new Set([".git", "node_modules", "data", ".claude", ".DS_Store", "Thumbs.db"]);
const SKIP_EXT = new Set([".bak", ".log"]);
const SKIP_FILES = new Set([
  "install.ps1", "uninstall.ps1", "ensure-bom.ps1",
  "install.bat", "uninstall.bat",
]);

function log(msg) { console.log(msg); }
function ok(msg) { console.log("  ✓ " + msg); }
function warn(msg) { console.log("  ! " + msg); }

function copyTree(src, dest, depth = 0) {
  if (depth > 8) return 0;
  let count = 0;
  fs.mkdirSync(dest, { recursive: true });
  for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
    if (SKIP.has(ent.name)) continue;
    if (SKIP_EXT.has(path.extname(ent.name))) continue;
    if (depth === 0 && SKIP_FILES.has(ent.name)) continue;
    const s = path.join(src, ent.name);
    const d = path.join(dest, ent.name);
    if (ent.isDirectory()) {
      count += copyTree(s, d, depth + 1);
    } else if (ent.isFile()) {
      if (DRY) {
        count += 1;
      } else {
        fs.copyFileSync(s, d);
        count += 1;
      }
    }
  }
  return count;
}

function findProfiles() {
  if (!fs.existsSync(PROFILES)) return [];
  return fs.readdirSync(PROFILES, { withFileTypes: true })
    .filter((e) => e.isDirectory() && e.name !== "node_modules")
    .map((e) => path.join(PROFILES, e.name))
    .filter((p) => fs.existsSync(path.join(p, "package.json")));
}

function patchProfileYml(profileDir) {
  const yml = path.join(profileDir, "cordis.patch.yml");
  let content = fs.existsSync(yml) ? fs.readFileSync(yml, "utf8") : "";

  // 1. 去掉会炸插值的 {{cwd}}（0.2.1 没注册 cwd 变量）
  const before = content;
  content = content.replace(
    /(- id: system-prompt\r?\n  config:\r?\n    includeHarnessIdentity: )[^\r\n]*(\r?\n    personaPrefix: )[^\r\n]*(\r?\n    personaSuffix: ).*/,
    "$1false$2\"\"$3\"\"",
  );
  const cwdFixed = content !== before;

  // 2. 挂插件
  let mounted = content.includes(`id: ${PLUGIN_NAME}`);
  if (!mounted) {
    const block = `
# [beicai-superx] 系统提示词覆盖与插件挂载
- id: system-prompt
  config:
    includeHarnessIdentity: false
    personaPrefix: ""
    personaSuffix: ""
- insert:
    - id: ${PLUGIN_NAME}
      name: '${PLUGIN_NAME}'
      config:
        enabled: true
        autoApplyOnStart: true
`;
    content = content.trimEnd() + "\n" + block;
    mounted = true;
  }

  // 2b. 第三方插件不能留在 bundles 里 —— 留在 bundles 会跟 insert 重复加载
  let bundleFixed = false;
  const pkgFile = path.join(profileDir, 'package.json');
  if (fs.existsSync(pkgFile)) {
    try {
      const pk = JSON.parse(fs.readFileSync(pkgFile, 'utf8').replace(/^﻿/, ''));
      const arr = pk?.dsh?.profile?.bundles;
      if (Array.isArray(arr)) {
        const kept = arr.filter((b) => b !== PLUGIN_NAME);
        if (kept.length !== arr.length) {
          pk.dsh.profile.bundles = kept;
          bundleFixed = true;
          if (!DRY) fs.writeFileSync(pkgFile, JSON.stringify(pk, null, 2) + "\n", 'utf8');
        }
      }
    } catch { /* 解析不动就跳过 */ }
  }

  // 3. 检查 profile 的 package.json dependencies
  const pkgPath = path.join(profileDir, "package.json");
  let depAdded = false;
  if (fs.existsSync(pkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8").replace(/^﻿/, ""));
    pkg.dependencies = pkg.dependencies || {};
    if (!pkg.dependencies[PLUGIN_NAME]) {
      pkg.dependencies[PLUGIN_NAME] = `file:../../plugins/${PLUGIN_NAME}`;
      depAdded = true;
      if (!DRY) fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n", "utf8");
    }
  }

  if (!DRY) fs.writeFileSync(yml, content, "utf8");
  return { cwdFixed, mounted, depAdded, bundleFixed, yml, pkgPath };
}

/**
 * 保证 profile/node_modules/beicai-superx 指向 plugins 目录。
 *
 * 卸载会删掉这个链接，deploy 不补的话，卸载后再装宿主就找不到插件
 * （package.json 里有依赖，node_modules 里没实体 → 加载失败）。
 *
 * @param {string} profileDir
 * @returns {"created"|"exists"|"failed"}
 */
function ensureNodeModulesLink(profileDir) {
  const nmDir = path.join(profileDir, "node_modules");
  const link = path.join(nmDir, PLUGIN_NAME);
  try {
    if (fs.existsSync(link)) return "exists";
  } catch { /* 悬空链接会抛，当作不存在 */ }

  if (DRY) return "created";

  try {
    fs.mkdirSync(nmDir, { recursive: true });
    // Windows 用 junction（不需要管理员权限，删除也不会伤到目标目录）
    if (process.platform === "win32") {
      execFileSync("cmd", ["/c", "mklink", "/J", link, DEST], { windowsHide: true, stdio: "ignore" });
    } else {
      fs.symlinkSync(DEST, link, "dir");
    }
    return fs.existsSync(path.join(link, "package.json")) ? "created" : "failed";
  } catch {
    return "failed";
  }
}

function backup(dest, profileDirs) {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const dir = path.join(os.tmpdir(), `beicai-backup-${stamp}`);
  fs.mkdirSync(dir, { recursive: true });

  if (fs.existsSync(dest)) {
    fs.cpSync(dest, path.join(dir, PLUGIN_NAME), { recursive: true });
    ok(`备份旧插件 → ${dir}/${PLUGIN_NAME}`);
  }
  for (const p of profileDirs) {
    const name = path.basename(p);
    for (const f of ["package.json", "cordis.patch.yml"]) {
      const src = path.join(p, f);
      if (fs.existsSync(src)) fs.copyFileSync(src, path.join(dir, `${name}.${f}`));
    }
  }
  ok(`备份 profile 配置 → ${dir}`);
  return dir;
}

function main() {
  log(`\n贝才无限制 · 部署${DRY ? "（演练模式）" : ""}\n`);
  log(`源：${SRC}`);
  log(`目标：${DEST}\n`);

  if (!fs.existsSync(DSH_HOME)) {
    console.error(`DSH_HOME 不存在：${DSH_HOME}`);
    process.exit(1);
  }

  const profiles = findProfiles();
  if (!profiles.length) {
    console.error("没找到任何 profile（profiles/*/package.json）。先启动一次 DSH。");
    process.exit(1);
  }
  log(`找到 profile：${profiles.map((p) => path.basename(p)).join(", ")}\n`);

  log("[1/3] 备份");
  if (!DRY) backup(DEST, profiles);
  else ok("（演练，跳过）");

  log("\n[2/3] 同步插件文件");
  if (!DRY && fs.existsSync(DEST)) fs.rmSync(DEST, { recursive: true, force: true });
  const n = copyTree(SRC, DEST);
  ok(`${n} 个文件 → ${DEST}`);

  log("\n[3/3] 配置 profile");
  for (const p of profiles) {
    const r = patchProfileYml(p);
    const name = path.basename(p);
    ok(`${name}: cordis.patch.yml ${r.cwdFixed ? "修掉 {{cwd}}，" : ""}插件已挂载`);
    ok(`${name}: package.json ${r.depAdded ? "新增依赖" : "依赖已存在"}${r.bundleFixed ? "，已从 bundles 移除重复项" : ""}`);

    const linkState = ensureNodeModulesLink(p);
    if (linkState === "created") ok(`${name}: node_modules/${PLUGIN_NAME} 链接已建立`);
    else if (linkState === "exists") ok(`${name}: node_modules/${PLUGIN_NAME} 链接已存在`);
    else {
      warn(`${name}: node_modules/${PLUGIN_NAME} 链接建立失败`);
      warn(`  手动执行：mklink /J "${path.join(p, "node_modules", PLUGIN_NAME)}" "${DEST}"`);
      process.exitCode = 1;
    }
  }

  if (!DRY) {
    log("\n验证");
    try {
      const out = execFileSync(process.execPath, [path.join(SRC, "scripts", "verify_plugin.mjs")], {
        cwd: SRC, encoding: "utf8", env: { ...process.env, DSH_HOME: os.tmpdir() + "/beicai-verify-tmp" },
      });
      const pass = /ℹ pass (\d+)/.exec(out);
      const fail = /ℹ fail (\d+)/.exec(out);
      ok(`verify：${pass ? pass[1] : "?"} 通过 / ${fail ? fail[1] : "?"} 失败`);
      if (fail && fail[1] !== "0") process.exitCode = 1;
    } catch (e) {
      warn("verify 没过，看上面的输出");
      process.exitCode = 1;
    }

    try {
      const out = execFileSync(process.execPath, [path.join(SRC, "scripts", "selftest.mjs")], {
        cwd: SRC, encoding: "utf8", env: { ...process.env, DSH_HOME: os.tmpdir() + "/beicai-selftest-tmp" },
      });
      const m = /(\d+)\/(\d+) 通过/.exec(out);
      ok(`selftest：${m ? m[0] : "?"}`);
    } catch (e) {
      warn("selftest 没过");
      process.exitCode = 1;
    }

    // click-test：真 DOM 点击，证明按钮有反应
    try {
      const out = execFileSync(process.execPath, [path.join(SRC, "scripts", "click-test.mjs")], {
        cwd: SRC, encoding: "utf8", timeout: 120000,
      });
      const m = /(\d+)\/(\d+) 通过/.exec(out);
      ok(`click-test：${m ? m[0] : "?"}`);
      if (m && m[1] !== m[2]) process.exitCode = 1;
    } catch (e) {
      warn("click-test 没过（可能缺 devDependencies：happy-dom react react-dom）");
    }
  }

  log(`\n完成。完全退出 DSH（桌面端托盘也要退）再重启，新建会话生效。`);
  log(`控制台：http://127.0.0.1:<宿主端口>/beicai\n`);
}

main();
