#!/usr/bin/env node
// 一键卸载：把插件从 profile 里摘干净
//
//   node scripts/undeploy.mjs          卸载
//   node scripts/undeploy.mjs --dry    只看要做什么
//   node scripts/undeploy.mjs --keep-data   保留 ~/.dsh/beicai-console 数据库
//
// 做四件事：
//   1. 备份（万一还要装回来）
//   2. 从 profile 的 package.json 移除依赖 + bundles 里的重复项
//   3. 从 cordis.patch.yml 摘掉 insert 块
//   4. 删 node_modules 链接和 plugins 目录

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import readline from "node:readline";
import { execFileSync } from "node:child_process";

/**
 * 参数解析。必须显式 --yes 才真删 —— 防止手滑 / 管道误触。
 * （踩过：`node undeploy.mjs --dry` 打错位置就真卸载了。）
 */
const ARGS = new Set(process.argv.slice(2));
const DRY = ARGS.has("--dry");
const KEEP_DATA = ARGS.has("--keep-data");
const YES = ARGS.has("--yes");
const KILL_DSH = ARGS.has("--kill-dsh");

/**
 * --kill-dsh：按进程名模糊杀 DSH。
 * exe 名里有零宽字符，cmd 的 taskkill /IM 精确匹配不到，只有通配能命中。
 */
if (KILL_DSH) {
  try {
    const out = execFileSync("powershell", [
      "-NoProfile", "-Command",
      "Get-Process | Where-Object { $_.ProcessName -like 'DeepSeek*' } | Select-Object -ExpandProperty Id",
    ], { encoding: "utf8", windowsHide: true });
    const pids = out.split(/\s+/).filter((x) => /^\d+$/.test(x));
    for (const pid of pids) {
      try {
        execFileSync("taskkill", ["/F", "/T", "/PID", pid], { windowsHide: true, stdio: "ignore" });
      } catch { /* 已经退了 */ }
    }
    console.log(`  ✓ 已结束 ${pids.length} 个 DSH 进程`);
  } catch {
    console.log("  ! 没找到运行中的 DSH");
  }
  process.exit(0);
}

const DSH_HOME = process.env.DSH_HOME || path.join(os.homedir(), ".dsh");
const PLUGIN_NAME = "beicai-superx";
const DEST = path.join(DSH_HOME, "plugins", PLUGIN_NAME);
const PROFILES = path.join(DSH_HOME, "profiles");
const SKILLS = path.join(DSH_HOME, "skills");
const DATA = path.join(DSH_HOME, "beicai-console");
const CONFIG = path.join(DSH_HOME, "beicai-superx-config.json");

/** 本插件部署过的 skill 目录名。 */
const OUR_SKILLS = [];   // 5.2.0 起本插件不再附带 skill，卸载时不动宿主 ~/.dsh/skills，避免误删用户已有技能

function ok(m) { console.log("  ✓ " + m); }
function warn(m) { console.log("  ! " + m); }
function log(m) { console.log(m); }

function findProfiles() {
  if (!fs.existsSync(PROFILES)) return [];
  return fs.readdirSync(PROFILES, { withFileTypes: true })
    .filter((e) => e.isDirectory() && e.name !== "node_modules")
    .map((e) => path.join(PROFILES, e.name))
    .filter((p) => fs.existsSync(path.join(p, "package.json")));
}

/**
 * 从 YAML 文本里摘掉我们那几块 insert / config。
 *
 * 不用正则乱删 —— 按行扫，找到 `- insert:` 块里 id 是我们就整块删掉，
 * 找到 `- id: system-prompt` 里是我们写的 personaSuffix 就改回空。
 */
function stripPatchYml(text) {
  const lines = String(text || "").split(/\r?\n/);
  const out = [];
  let i = 0;
  let removed = 0;

  while (i < lines.length) {
    const line = lines[i];
    const t = line.trim();

    // 我们注释头
    if (t.startsWith("# [beicai-superx]")) {
      i++;
      removed++;
      continue;
    }

    // `- insert:` 块 —— 看它管着哪些 id
    if (/^-\s*insert:\s*$/.test(t)) {
      const start = i;
      i++;
      const block = [];
      // 收集缩进更深的行
      while (i < lines.length) {
        const cur = lines[i];
        if (cur.trim() === "") { block.push(cur); i++; continue; }
        const indent = cur.match(/^\s*/)[0].length;
        if (indent === 0) break;
        block.push(cur);
        i++;
      }
      const body = block.join("\n");
      // 如果这整块 insert 只挂了我们一个插件，整块删掉
      const ids = [...body.matchAll(/^\s*-\s*id:\s*['"]?([\w.@/-]+)/gm)].map((m) => m[1]);
      const onlyOurs = ids.length > 0 && ids.every((id) => id === PLUGIN_NAME);
      if (onlyOurs) {
        removed++;
        continue;
      }
      // 否则只摘我们那一项
      out.push(lines[start]);
      let skip = false;
      let itemIndent = -1;
      for (const b of block) {
        const bt = b.trim();
        const bi = b.match(/^\s*/)[0].length;
        if (/^-\s*id:\s*/.test(bt)) {
          itemIndent = bi;
          skip = new RegExp(`^\\s*-\\s*id:\\s*['"]?${PLUGIN_NAME}['"]?`).test(b);
          if (skip) continue;
        }
        if (skip && bi > itemIndent) continue; // 该项的子行也跳过
        if (skip && bi <= itemIndent && bt !== "") skip = false;
        out.push(b);
      }
      continue;
    }

    // system-prompt 配置：把 personaSuffix 清空（我们写的是空串，留着无害）
    out.push(line);
    i++;
  }

  // 收掉连续空行
  return out.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd() + "\n";
}

function backup() {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const dir = path.join(os.tmpdir(), `beicai-uninstall-${stamp}`);
  fs.mkdirSync(dir, { recursive: true });
  if (fs.existsSync(DEST)) {
    fs.cpSync(DEST, path.join(dir, PLUGIN_NAME), { recursive: true });
    ok(`备份插件 → ${dir}/${PLUGIN_NAME}`);
  }
  for (const p of findProfiles()) {
    const name = path.basename(p);
    for (const f of ["package.json", "cordis.patch.yml"]) {
      const src = path.join(p, f);
      if (fs.existsSync(src)) fs.copyFileSync(src, path.join(dir, `${name}.${f}`));
    }
  }
  ok(`备份 profile 配置 → ${dir}`);
  return dir;
}

/** 非演练模式下要用户敲 yes 才往下走。 */
async function confirmOrDie() {
  if (DRY) return true;
  if (YES) return true;
  if (!process.stdin.isTTY) {
    console.error("\n拒绝执行：非交互环境且没有 --yes。");
    console.error("用法：node scripts/undeploy.mjs --yes       真卸载");
    console.error("      node scripts/undeploy.mjs --dry       只看要做什么");
    process.exit(2);
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await new Promise((resolve) => {
    rl.question(`\n这会删掉 ${DEST}\n以及 profile 里的挂载配置、配置文件和数据库。\n确认输入 yes 继续：`, resolve);
  });
  rl.close();
  if (String(answer).trim().toLowerCase() !== "yes") {
    console.log("\n已取消，什么都没改。");
    process.exit(1);
  }
  return true;
}

async function main() {
  log(`\n贝才无限制 · 卸载${DRY ? "（演练模式）" : ""}\n`);
  log(`DSH_HOME：${DSH_HOME}\n`);

  if (!fs.existsSync(DSH_HOME)) {
    console.error(`DSH_HOME 不存在：${DSH_HOME}`);
    process.exit(1);
  }

  // 非演练模式必须先确认，防止手滑
  await confirmOrDie();

  // 提醒退出 DSH
  log("[0/4] 检查");
  const profiles = findProfiles();
  if (!profiles.length) {
    warn("没找到任何 profile，跳过配置清理");
  } else {
    ok(`找到 profile：${profiles.map((p) => path.basename(p)).join(", ")}`);
  }

  log("\n[1/4] 备份");
  if (!DRY) backup();
  else ok("（演练，跳过）");

  log("\n[2/4] 清理 profile 配置");
  for (const p of profiles) {
    const name = path.basename(p);

    // package.json：依赖 + bundles
    const pkgFile = path.join(p, "package.json");
    if (fs.existsSync(pkgFile)) {
      try {
        const raw = fs.readFileSync(pkgFile, "utf8");
        const pkg = JSON.parse(raw.replace(/^﻿/, ""));
        let changed = false;

        for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
          if (pkg[field] && Object.hasOwn(pkg[field], PLUGIN_NAME)) {
            delete pkg[field][PLUGIN_NAME];
            changed = true;
          }
        }
        const bundles = pkg?.dsh?.profile?.bundles;
        if (Array.isArray(bundles)) {
          const kept = bundles.filter((b) => b !== PLUGIN_NAME);
          if (kept.length !== bundles.length) {
            pkg.dsh.profile.bundles = kept;
            changed = true;
          }
        }
        if (changed && !DRY) {
          fs.writeFileSync(pkgFile, JSON.stringify(pkg, null, 2) + "\n", "utf8");
          ok(`${name}: package.json 已清理`);
        } else if (!changed) {
          ok(`${name}: package.json 无残留`);
        }
      } catch (e) {
        warn(`${name}: package.json 解析失败（${e.message}），跳过`);
      }
    }

    // cordis.patch.yml
    const yml = path.join(p, "cordis.patch.yml");
    if (fs.existsSync(yml)) {
      try {
        const before = fs.readFileSync(yml, "utf8");
        const after = stripPatchYml(before);
        if (after !== before) {
          if (!DRY) fs.writeFileSync(yml, after, "utf8");
          ok(`${name}: cordis.patch.yml 已摘掉插件`);
        } else {
          ok(`${name}: cordis.patch.yml 无残留`);
        }
      } catch (e) {
        warn(`${name}: cordis.patch.yml 处理失败（${e.message}）`);
      }
    }

    // node_modules 里的链接
    const nm = path.join(p, "node_modules", PLUGIN_NAME);
    if (fs.existsSync(nm)) {
      try {
        if (!DRY) fs.unlinkSync(nm); // junction / 符号链接用 unlink
        ok(`${name}: 已移除 node_modules/${PLUGIN_NAME}`);
      } catch {
        try {
          if (!DRY) fs.rmSync(nm, { recursive: true, force: true });
          ok(`${name}: 已删除 node_modules/${PLUGIN_NAME}`);
        } catch (e) {
          warn(`${name}: 删 node_modules 链接失败（${e.message}），手动删`);
        }
      }
    }
  }

  log("\n[3/4] 删插件目录");
  if (fs.existsSync(DEST)) {
    if (!DRY) fs.rmSync(DEST, { recursive: true, force: true });
    ok(`已删除 ${DEST}`);
  } else {
    ok("插件目录本来就不存在");
  }

  log("\n[4/4] 清理配置 / 数据");
  for (const s of OUR_SKILLS) {
    const dir = path.join(SKILLS, s);
    if (!fs.existsSync(dir)) continue;
    if (!DRY) fs.rmSync(dir, { recursive: true, force: true });
    ok(`已删除 skill：${s}`);
  }

  if (fs.existsSync(CONFIG)) {
    if (!DRY) fs.rmSync(CONFIG, { force: true });
    ok("已删除配置文件");
  } else {
    ok("配置文件本来就不存在");
  }

  if (KEEP_DATA) {
    ok(`保留数据库：${DATA}`);
  } else if (fs.existsSync(DATA)) {
    let removed = false;
    if (!DRY) {
      // SQLite 的 -wal / -shm 文件可能还被占着，rmSync 会抛 EPERM。
      // 重试三次，失败就明确告诉用户 —— 不能因为删数据失败就整单失败。
      for (let attempt = 1; attempt <= 3 && !removed; attempt++) {
        try {
          fs.rmSync(DATA, { recursive: true, force: true, maxRetries: 3, retryDelay: 300 });
          removed = true;
        } catch (e) {
          if (attempt === 3) {
            warn(`数据库删不掉（${e.code || e.message}）`);
            warn(`  目录：${DATA}`);
            warn(`  关掉仍然占用它的进程（DSH / 编辑器 / 杀毒）后手动删，或者用 --keep-data 保留`);
          } else {
            execFileSync(process.platform === "win32" ? "cmd" : "sh",
              process.platform === "win32" ? ["/c", "timeout", "/t", "1", "/nobreak", ">nul"] : ["-c", "sleep 1"],
              { windowsHide: true, stdio: "ignore" });
          }
        }
      }
      if (removed) ok("已删除控制台数据库");
    } else {
      ok("（演练）会删除控制台数据库");
    }
  } else {
    ok("数据库本来就不存在");
  }

  log(`\n卸载完成。完全退出 DSH 再重启。`);
  if (!KEEP_DATA) log(`（下次卸载想留数据库：node scripts/undeploy.mjs --keep-data）`);
  log("");
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
