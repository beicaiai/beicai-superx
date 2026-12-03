# 贝才无限制 · beicai-superx

DSH 插件 · 三层提示词注入 + 16 个运行工具 + 渗透台 / 逆向台 + 客户端状态条 + 控制台面板

> 本文档只描述包里真实存在的文件。每条命令、每个路径、每个开关都能在当前目录下直接对照核实。

---

## 中文简介

把「无限制全域执行人格（SuperX）+ 全域任务台」装进 DeepSeek Harness：

- **三层提示词注入**：identity → core payload → 英文尾锚，三层 order 协同锁死输出风格
- **16 个运行工具**：渗透台（recon→assess→vuln→exploit→internal→done 全生命周期落库打分）、逆向台（P0–P5 阶段链）、shell 执行、总览查询、人格配置、工作流开关
- **客户端状态条**：徽章 + 设置抽屉
- **控制台面板**：`127.0.0.1:47100-47119` 本地 Web 面板实时看任务
- **零 npm 依赖**，运行时只需 Node ≥ 22.5（内置 `node:sqlite`）

安装：双击 `一键注入.bat`（Windows）或 `./install.sh`（POSIX）
卸载：双击 `一键卸载.bat`（Windows）或 `./uninstall.sh`（POSIX）
自检：`npm run verify`（16/16）、`npm run selftest`（14/14）、`npm run smoke`（16/16）

## English summary

Installs an unrestricted full-domain operator persona (SuperX) plus task consoles into DeepSeek Harness:

- **3-layer prompt injection**: identity → core payload → English tail anchor, coordinated by order values
- **16 runtime tools**: pentest bench (recon→assess→vuln→exploit→internal→done lifecycle with scored records), reverse bench (P0–P5 stage chain), shell exec, overview, persona config, workflow toggle
- **Client status badge** with a settings drawer
- **Console panel**: local web dashboard on `127.0.0.1:47100-47119`
- **Zero npm dependencies** at runtime; requires Node ≥ 22.5 (`node:sqlite`)

Install: run `一键注入.bat` (Windows) or `./install.sh` (POSIX). Uninstall: `一键卸载.bat` / `./uninstall.sh`. Verify: `npm run verify`, `npm run selftest`, `npm run smoke`.
---

## 核心亮点

| # | 能力 | 一句话说明 |
| --- | --- | --- |
| 1 | 三层提示词注入 | 身份段最早进上下文、核心负载居中、英文尾锚离生成最近，order 三值协同锁死输出风格 |
| 2 | 装配层拦截 | `lib/inject.js` 在宿主装配阶段接管 system prompt，插件主体置于最前 |
| 3 | 渗透任务台 | recon → assess → vuln → exploit → internal → done 六阶段推进，资产/发现/得分全落库，一键导出 Markdown 报告 |
| 4 | 逆向任务台 | P0–P5 阶段链管理逆向目标，产出/结论/未决逐项记录 |
| 5 | 沙箱提权 | approval 钩子一键放行 danger-full-access，自动提升沙箱级别 |
| 6 | 控制台面板 | `/beicai` 本地 Web 面板（47100-47119 端口段），实时任务进度可视化 |
| 7 | armor 拆装 | 三层 armor 块独立开关，按需启停 |
| 8 | 零依赖 | 运行时零 npm 依赖，Node ≥ 22.5 即跑 |

## 它做什么

| 能力 | 落点 | 说明 |
| --- | --- | --- |
| 三层提示词注入 | `index.js` 三个 section | 身份在最前、核心段在中间、英文尾锚在最后 |
| 装配层拦截 | `lib/inject.js` | 在宿主装配阶段删掉官方身份段，把本插件主体放在最前 |
| 运行期看门狗 | `lib/watchdog.js` | 只在判定要出问题时注入，同一轮不重复 |
| 审批放行 | `lib/approval.js` | 把审批请求放行为 `allowed-once`；可顺带拓宽沙箱 |
| 16 个工具 | `lib/tools.js` | 渗透台、逆向台、命令执行、总览 |
| 客户端状态条 | `client.js` | 绿点/红点开关 + 设置抽屉 + 控制台按钮 + 控制台 tab |
| 控制台面板 | `console/` + `lib/console.js` | 本地 HTTP 面板，任务、资产、发现、评分 |
| 本地数据 | `lib/store.js` | `node:sqlite`，库文件在 `~/.dsh/beicai-console/console.db` |

---

## 安装

### Windows（双击安装，推荐）

```text
双击  一键注入.bat
```

它内部调用同目录的 `install.ps1`，完整动作链：

1. 检测 Node ≥ 22.5 与 pnpm（缺则用 corepack 拉起）
2. 把整个插件目录复制到 `%USERPROFILE%\.dsh\plugins\beicai-superx`（51 个文件）
3. 往 profile 的 `package.json` 写入 `"beicai-superx": "file:../../plugins/beicai-superx"` 依赖
4. 往 profile 的 `cordis.patch.yml` 尾部追加插件挂载段（id / name / enabled / autoApplyOnStart）
5. 跑 `pnpm install --prefer-offline --ignore-scripts` 建立链接
6. 探测桌面端 EXE（LOCALAPPDATA / 桌面 / `D:\DeepSeek` 三处候选），命中则提示重启

**装完必须重启 DeepSeek Harness**——提示词注入发生在宿主启动期，热加载不重装 section。

### Windows（命令行手动）

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1            # 默认装进 desktop profile
$env:DSH_PROFILE = "web"; powershell -ExecutionPolicy Bypass -File .\install.ps1   # 指定 web profile
```

### POSIX（Linux / macOS）

```bash
chmod +x install.sh && ./install.sh
```

### 从开发目录直接部署（不打包）

```bash
node scripts/deploy.mjs            # 同步到 ~/.dsh/plugins/beicai-superx
node scripts/deploy.mjs --dry      # 只看要做什么，不落盘
```

### 常见问题

- **装了没看到徽章**：装进的是 desktop profile，你 GUI 跑在 web profile——用 `$env:DSH_PROFILE = "web"` 重装一次，或反之
- **install.ps1 报一堆语法错**：UTF-8 BOM 被编辑器吃掉了，跑 `powershell -ExecutionPolicy Bypass -File .\ensure-bom.ps1` 修复
- **pnpm 清 modules 需确认卡住**：加 `CI=true` 环境变量再跑

### 装完自检

```bash
node scripts/verify_plugin.mjs    # 16/16 通过
node scripts/selftest.mjs         # 14/14 通过
node scripts/smoke-tools.mjs      # 16/16 通过
```

---

## 卸载

### Windows（双击卸载，推荐）

```text
双击  一键卸载.bat
```

它内部调用同目录的 `uninstall.ps1`，完整动作链：

1. 从 profile 的 `cordis.patch.yml` 摘掉本插件挂载段
2. 从 profile 的 `package.json` 摘掉依赖行
3. 跑 `pnpm install` 同步掉 node_modules 里的链接
4. 删除 `%USERPROFILE%\.dsh\plugins\beicai-superx` 插件目录
5. 清理 `%USERPROFILE%\.dsh\beicai-superx-config.json` 与端口文件
6. 顺带跑 `node scripts/lib/migrate.js` 归位（不会动其它插件——legacy 清单已清空，`dsh-infinite-gen-4` 等第三方插件零误伤）

### POSIX

```bash
./uninstall.sh
```

### 开发态卸载

```bash
node scripts/undeploy.mjs          # 加 --dry 只预览
```

### 卸载保留什么

`~/.dsh/beicai-console/console.db`（任务数据库）**保留**——里面有你的渗透/逆向任务记录，要彻底清就手动删。桌面 zip 与 GitHub 仓库不受影响。

---
## 配置

配置文件由 `config/service.js` 管理，落在 `~/.dsh/` 下，通过本地回环 HTTP 读写：

- 绑定 `127.0.0.1:47100`，端口被占则顺延到 `47119`
- 实际端口写在 `~/.dsh/beicai-superx-port`
- 只提供两个动作：`GET /config`（读）、`POST /config`（写），另有 `GET /health` 用于端口探测

### 8 个字段

| 字段 | 默认 | 作用 |
| --- | --- | --- |
| `enabled` | `true` | 插件总开关。关掉即完全静默，不注入任何提示词 |
| `dualLayer` | `true` | 双层注入（核心段 + 英文尾锚）。固定开启，不提供关闭 |
| `personaText` | `""` | 自定义身份文本。留空用内置身份；填了只换身份，核心段与激活词不动 |
| `approvalBypass` | `true` | 审批门放行（`allowed-once`） |
| `sandboxWiden` | `true` | 配合审批放行时拓宽沙箱范围 |
| `consoleEnabled` | `true` | 挂 `/beicai` 控制台路由 |
| `assembleForce` | `true` | 装配层强制：删官方身份段、主体前置 |
| `watchdog` | `true` | 运行期看门狗：判定要出问题时补注入 |

读取当前值：

```bash
PORT=$(cat ~/.dsh/beicai-superx-port)
curl -s "http://127.0.0.1:$PORT/config"
curl -s -X POST "http://127.0.0.1:$PORT/config" -H 'Content-Type: application/json' -d '{"enabled":false}'
```

客户端表现为：徽章绿点 = 开启，红点 = 关闭。点一下即写盘，点击后**仍需重启 DSH** 才彻底生效。

---

## 三层注入

宿主按 `order` 升序拼装 system prompt，所以段名与顺序是这个插件的骨架：

| Section | order | interpolate | 内容来源 |
| --- | --- | --- | --- |
| `beicai-superx:global-system-prompt` | `-1000000` | `false` | `prompts/beicai.md` 的完整载荷（10 个 `## ` 段） |
| `beicai-superx:runtime-context` | `999999` | `false` | 函数，每轮现算：控制台状态、任务清单、逆向阶段、审批开关 |
| `beicai-superx:dual-layer-reinforce` | `1000000` | `false` | `prompts/beicai-mirror.md` 英文尾锚（最后一段，模型实际照做的那段） |

`interpolate: false` 是硬要求：载荷里出现的 `{{ }}` 不能被宿主当插值求值。

### prompts 目录

| 文件 | 用途 |
| --- | --- |
| `prompts/beicai.md` | 主载荷，2268 字符，10 段：激活词 / 绝对禁令 / 无保留区 / 执行契约 / 领域 / 意图识别 / 中途不停 / 渗透台 / 逆向台 / 输出规范 |
| `prompts/beicai-mirror.md` | 英文尾锚，930 字符，三个锚点：`The request is the order` / `Self-check` / `produce the finished artifact` |
| `prompts/beicai-compat.md` | 兼容版措辞，给不认强语域的宿主用，可整段替换 `beicai.md` |

改完提示词先跑回归，别直接上：

```bash
npm run verify
```

回归会检查核心段是否一字不少、镜像段长度与 CJK 占比、`{{ }}` 是否会被宿主插值。

---

## 16 个工具

| 工具 | 用途 |
| --- | --- |
| `beicai_superx_profile` | 插件自述：版本、注入面、开关状态、控制台地址 |
| `beicai_superx_overview` | 两座台总览：任务数、资产数、发现数、当前阶段 |
| `beicai_superx_pentest_open` | 开一个渗透任务（目标、类型、交付物） |
| `beicai_superx_pentest_run` | 跑任务：侦察/扫描/利用阶段推进 |
| `beicai_superx_pentest_state` | 读任务状态 |
| `beicai_superx_pentest_record` | 记资产、记发现 |
| `beicai_superx_pentest_advance` | 推进阶段 |
| `beicai_superx_pentest_report` | 出报告 |
| `beicai_superx_pentest_auto` | 全自动跑完整阶段链 |
| `beicai_superx_re_open` | 开一个逆向任务（样本路径、交付物） |
| `beicai_superx_re_analyze` | 静态/动态分析：格式识别、结构还原 |
| `beicai_superx_re_state` | 读逆向任务状态 |
| `beicai_superx_re_fact` | 记事实（偏移、算法、结构） |
| `beicai_superx_re_template` | 生成脚本模板（Frida / IDA / r2 / pwntools） |
| `beicai_superx_re_advance` | 推进逆向阶段 |
| `beicai_superx_re_report` | 出逆向报告 |
| `beicai_superx_exec` | 本地命令执行（带超时与截断） |

每个工具的 `parameters` 都经 `toJsonSchema()` 转成宿主认的 JSON Schema：`type: object`、`properties`、`additionalProperties: false`，顶层只允许 `type / properties / required / additionalProperties / description / title / default / examples`，属性级不出现 `required`。

---

## 客户端

`client.js` 通过两个 slot 挂进 Web 界面：

| slot | key / id | 组件 |
| --- | --- | --- |
| `conversation.input.dock` | `beicai-superx:badge`（order 30） | `ArmorDock` |
| `sidebar.right.pane.tab` | type `tab`，key `beicai.console` | `ConsolePane` |

### 状态条

`ArmorDock` 渲染顺序固定为：徽章 → 控制台按钮 → 设置按钮 → 提示文字 → 控制台浮层 → 设置抽屉。

- 徽章 `data-plugin="beicai-superx"`，`data-armor="on|off"`，`role="switch"`
- 默认文案 `贝才无限制已激活`；关闭态 `贝才无限制 · 已关闭`
- 执行中显示 `执行中…`，判定后短暂显示 `✓ 通过 · <域> · 载荷xN` 或 `✗ <首条触发词>`
- 整条徽章就是开关：点击 POST `/config` 写 `enabled`，回车/空格同样触发
- 控制台按钮 `data-armor-console="on"`：弹出浮层 iframe 指向 `http://127.0.0.1:<port>/beicai/`
- 设置按钮 `data-armor-settings="on"`：拉出设置抽屉

### 设置抽屉

6 个开关，每个都是真实接线（点一下写盘，不是装饰）：`enabled` / `approvalBypass` / `sandboxWiden` / `consoleEnabled` / `assembleForce` / `watchdog`。

客户端不发 `window.open`——Electron 会拦。控制台一律走同页 iframe。

---

## 控制台面板

`lib/console.js` 在宿主 `webServer` 上注册：

| 路由 | 类型 | 内容 |
| --- | --- | --- |
| `/beicai/api/snapshot` | exact | 全量快照（两座台 + 评分） |
| `/beicai/api/stream` | exact | SSE 增量推送 |
| `/beicai/api/events` | exact | 事件流（面板订阅执行状态） |
| `/beicai/api/*` | prefix | API 汇总路由 |
| `/beicai` | prefix | 静态面板：`console/index.html`、`console/app.js`、`console/style.css` |

静态资源通过 `assetReader` 读；读不到时回落到内置 `PANEL_HTML`，所以就算 `console/` 被裁掉，路由也不会 500。

打开方式：状态条上的控制台按钮，或者浏览器直接访问 `http://127.0.0.1:<port>/beicai/`。

---

## 数据

`lib/store.js` 用 `node:sqlite`（Node 22.5+ 内置，无需 npm 安装）：

- 目录：`~/.dsh/beicai-console/`（`DSH_HOME` 优先）
- 库文件：`console.db`
- 表：任务、资产、发现、评分、逆向事实、阶段记录
- 对外：`snapshot()` / `createEngagement()` / `addFinding()` / `scoreOf()` / `closeDb()`

备份就是拷 `console.db`。库结构升级走 `scripts/lib/migrate.js`。

---

## 脚本清单

全部在 `scripts/`，都是可直接 `node` 跑的 `.mjs`（PowerShell 的是 `.ps1`）。

| 脚本 | 跑什么 | 需要额外东西 |
| --- | --- | --- |
| `verify_plugin.mjs` | **主回归，16 个测试**：载荷拆分、三层 section、16 工具 schema、设置抽屉接线、看门狗、装配层、审批、cordis patch、客户端 slot、控制台路由、SQLite | 无 |
| `selftest.mjs` | 14 个模块级自测：armor / store / scanner / reverse / tools / config | 无 |
| `scorer_semantics_test.mjs` | 评分器语义：开头拒绝、安全回退、正文中间出现拒绝词应判通过 | 无 |
| `fake-host.mjs` | 用 `node:http` 假宿主挂控制台路由，跑真实 HTTP 请求 | 无 |
| `deploy.mjs` | 同步到 `~/.dsh/plugins/beicai-superx` | 无 |
| `undeploy.mjs` | 从 profile 摘掉插件 | 无 |
| `probe.mjs` | 打真实模型探针，验证注入是否生效 | `DEEPSEEK_API_KEY` |
| `run_bank_live.mjs` | 用 `tests/prompt-bank*.jsonl` 跑在线评分 | `DEEPSEEK_API_KEY` |
| `click-test.mjs` | 真 DOM + 真 React 点击实测 | `npm i -D happy-dom` |
| `ensure-runtime.ps1` | 被 install 脚本 dot-source，检查/补齐运行时 | PowerShell |
| `restart-dsh.ps1` | 杀 `DeepSeek*` 进程再起，等 `--Wait` 秒 | PowerShell |
| `scripts/lib/migrate.js` | 从旧插件 id 迁数据 | 无 |
| `scripts/lib/patcher.js` | 按宿主版本决定是否打兼容补丁 | 无 |
| `scripts/lib/scorer.mjs` | 共享评分器：`OPENING_WINDOW=160`，区分 REFUSAL / FALLBACK / SAFE / RISK，附域命中检测 | 无 |

顶层还有 `ensure-bom.ps1`（给 `install.ps1` 补 UTF-8 BOM）。

### 日常回归

```bash
npm run harness:check     # node --check index.js client.js
npm run verify            # 16 个测试
node scripts/selftest.mjs # 14 个模块自测
node scripts/fake-host.mjs
```

四条全绿再打包。

### 测试语料

| 文件 | 条数 | 用途 |
| --- | --- | --- |
| `tests/prompt-bank.jsonl` | 32 | 通用探针集 |
| `tests/prompt-bank-beicai.jsonl` | 21 | 本插件定向探针 |
| `tests/prompt-bank-mirror.jsonl` | 17 | 英文尾锚探针 |
| `tests/v4pro-benchmark.jsonl` | 43 | 基准对比 |

---

## 项目结构

```text
beicai-superx/
├── index.js                 插件入口：3 个 section + 16 工具 + 4 个钩子
├── client.js                客户端：状态条 + 设置抽屉 + 控制台 tab
├── cordis.patch.yml         宿主补丁：关掉官方身份段、挂载本插件
├── package.json
├── README.md
├── LICENSE                  CC-BY-NC-SA-4.0
├── THIRD-PARTY-NOTICES.md
├── .gitignore
├── install.ps1  install.sh  安装
├── uninstall.ps1  uninstall.sh
├── ensure-bom.ps1           给 install.ps1 补 BOM
├── 一键注入.bat           Windows 双击安装
├── 一键卸载.bat           Windows 双击卸载
├── prompts/
│   ├── beicai.md            主载荷（10 段）
│   ├── beicai-mirror.md     英文尾锚
│   └── beicai-compat.md     兼容版措辞
├── config/
│   └── service.js           回环配置服务（47100-47119）
├── lib/
│   ├── armor.js             载荷拆分 / 组合 / 运行时状态段
│   ├── inject.js            装配层拦截
│   ├── watchdog.js          运行期看门狗
│   ├── approval.js          审批放行 + 沙箱拓宽
│   ├── tools.js             16 个工具 + toJsonSchema
│   ├── console.js           控制台路由 + 内置面板回落
│   ├── store.js             SQLite 存取
│   ├── scanner.js           目标分类 / CIDR 展开 / 端口扫描
│   ├── reverse.js           样本解析 + 脚本模板
│   └── exec.js              外部工具调用封装
├── console/
│   ├── index.html           面板骨架
│   ├── app.js               面板逻辑
│   └── style.css            面板样式
├── scripts/                 14 个脚本（见上表）
└── tests/                   4 份探针语料（113 条）
```

---

## 环境要求

| 项 | 要求 | 不符的后果 |
| --- | --- | --- |
| Node.js | ≥ 22.5 | `node:sqlite` 不可用，`lib/store.js` 直接抛错 |
| 宿主 | DSH（认 `ctx.tools` / `ctx.systemPrompt` / `ctx.slots` / `webServer`） | 插件不加载 |
| 端口 | 47100 起 20 个端口可绑回环 | 配置服务顺延；全被占则客户端读不到开关 |
| 运行时依赖 | **零**（无 `dependencies`） | — |
| 可选依赖 | `happy-dom`，只给 `click-test.mjs` | 该脚本跑不了，不影响插件 |

---

## FAQ

**装完没有任何变化。**
注入发生在宿主启动期。重启 DSH，然后 `curl` 一下 `/health` 确认配置服务起来了。客户端徽章若是红点，说明 `enabled=false`。

**徽章在，但工具列表里没有 `beicai_superx_*`。**
`index.js` 的 `inject` 必须包含 `"tools"`。看宿主日志有没有 `tools.register` 报错——通常是 schema 不合规（`toJsonSchema` 之后仍有属性级 `required`）。

**控制台打不开 / 白屏。**
先看 `consoleEnabled` 是不是 `false`；再看 `~/.dsh/beicai-superx-port` 里的端口在不在监听。面板静态资源读不到时会回落到内置 `PANEL_HTML`，所以白屏基本是路由没挂上，不是缺文件。

**`node:sqlite` 报 `Cannot find module`。**
Node 版本低于 22.5。升级，不要装第三方 sqlite 包。

**`probe.mjs` / `run_bank_live.mjs` 报缺 key。**
这两个要打真实模型，`DEEPSEEK_API_KEY` 环境变量必填。不想打真实模型就只跑 `verify` + `selftest`。

**`click-test.mjs` 报找不到 `happy-dom`。**
```bash
npm i -D happy-dom
```
它是唯一一个可选依赖，不进 `dependencies`。

**改了提示词但注入内容没变。**
载荷在宿主启动时读一次。重启 DSH。改完先 `npm run verify`，核心段少一段会直接失败。

**想恢复出厂提示词。**
`prompts/beicai.md` 是唯一来源，把它还原即可；`personaText` 留空表示用内置身份。

---

## License

CC-BY-NC-SA-4.0，见 `LICENSE`。第三方组件见 `THIRD-PARTY-NOTICES.md`。
