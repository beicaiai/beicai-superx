#!/usr/bin/env bash
set -euo pipefail

PLUGIN_NAME="beicai-superx"
TARGET_PLUGINS=("$PLUGIN_NAME")
DSH_ROOT="${DSH_HOME:-$HOME/.dsh}"
PLUGINS_DIR="${DSH_ROOT}/plugins"

echo "==> 查找 profile 配置..."
for name in web default desktop; do
  pDir="${DSH_ROOT}/profiles/${name}"
  pkgPath="${pDir}/package.json"
  patchPath="${pDir}/cordis.patch.yml"

  if [[ -f "${pkgPath}" ]]; then
    node - "${pkgPath}" "${patchPath}" "${TARGET_PLUGINS[@]}" <<'NODE'
const fs = require("fs");
const [pkgPath, patchPath, ...legacy] = process.argv.slice(2);
if (fs.existsSync(pkgPath)) {
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  let changed = false;
  if (pkg.dependencies) {
    for (const old of legacy) {
      if (pkg.dependencies[old]) { delete pkg.dependencies[old]; changed = true; }
    }
  }
  if (pkg.dsh && pkg.dsh.profile && pkg.dsh.profile.bundles) {
    pkg.dsh.profile.bundles = pkg.dsh.profile.bundles.filter(b => !legacy.includes(b));
    changed = true;
  }
  if (changed) {
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
    console.log("    [OK] package.json 已更新: " + pkgPath);
  }
}

if (fs.existsSync(patchPath)) {
  let patchContent = fs.readFileSync(patchPath, "utf8");
  for (const old of legacy) {
    const reg = new RegExp("^([ \\t]*)-[ \\t]+insert:[ \\t]*\\r?\\n[ \\t]+-[ \\t]+id:[ \\t]+" + old + "[ \\t]*(?:\\r?\\n|(?![\\s\\S]))[\\s\\S]*?(?=^\\1-[ \\t]|(?![\\s\\S]))", "gm");
    patchContent = patchContent.replace(reg, "");
  }
  fs.writeFileSync(patchPath, patchContent.trim() + "\n");
  console.log("    [OK] cordis.patch.yml 已更新: " + patchPath);
}
NODE

    for old in "${TARGET_PLUGINS[@]}"; do
      rm -rf "${pDir}/node_modules/${old}" 2>/dev/null || true
    done

    (cd "${pDir}" && pnpm install >/dev/null 2>&1 || true)
  fi
done

for old in "${TARGET_PLUGINS[@]}"; do
  if [[ -d "${PLUGINS_DIR}/${old}" ]]; then
    rm -rf "${PLUGINS_DIR}/${old}"
    echo "    [OK] 已删除插件目录: ${PLUGINS_DIR}/${old}"
  fi
done

# 清理部署到 ~/.dsh/skills 的技能 skill
TARGET_SKILLS=()   # 5.2.0 起本插件不再附带 skill，卸载不动宿主 ~/.dsh/skills
SKILLS_DIR="${DSH_ROOT}/skills"
if [[ -d "${SKILLS_DIR}" ]]; then
  for s in "${TARGET_SKILLS[@]}"; do
    if [[ -d "${SKILLS_DIR}/${s}" ]]; then
      rm -rf "${SKILLS_DIR}/${s}"
      echo "    [OK] 已清理 skill: ${s}"
    fi
  done
fi

# 清理本地配置
CONFIG_PATH="${DSH_ROOT}/beicai-superx-config.json"
if [[ -f "${CONFIG_PATH}" ]]; then
  rm -f "${CONFIG_PATH}"
  echo "    [OK] 已清理配置文件: ${CONFIG_PATH}"
fi

echo "==> 贝才无限制卸载完成，请重启 DeepSeek Harness。"
