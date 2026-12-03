(() => {
  try {
    /* 贝才无限制 (beicai-superx) client half — toggle badge + settings drawer */
    window.__ModuleLoader__.load({
      id: "beicai-superx",
      factory: (require) => {
        var module = { exports: {} };
        var exports = module.exports;
        Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });

        var react = require("react");

        var inject = ["slots"];

        var ANIM_CSS = "@keyframes beicaiSuperxPulse{0%,100%{box-shadow:0 0 2px rgba(16,185,129,.5);opacity:1}50%{box-shadow:0 0 14px rgba(16,185,129,1);opacity:.6}}@keyframes beicaiSuperxFlash{0%{transform:scale(1)}30%{transform:scale(1.1)}100%{transform:scale(1)}}";

        var WRAP_STYLE = {
          display: "flex",
          justifyContent: "center",
          alignItems: "center",
          gap: "8px",
          width: "100%"
        };
        // iOS 液态玻璃：半透明 + 背景模糊 + 内高光 + 柔和阴影
        var BADGE_STYLE = {
          display: "inline-flex",
          alignItems: "center",
          gap: "6px",
          width: "fit-content",
          padding: "4px 12px",
          borderRadius: "999px",
          border: "1px solid rgba(255,255,255,0.42)",
          background: "rgba(255,255,255,0.32)",
          backdropFilter: "blur(20px) saturate(180%)",
          WebkitBackdropFilter: "blur(20px) saturate(180%)",
          boxShadow: "0 4px 18px rgba(0,0,0,0.10), inset 0 1px 0 rgba(255,255,255,0.9)",
          color: "#1c1c1e",
          fontSize: "11px",
          lineHeight: "16px",
          fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'PingFang SC', 'Segoe UI', sans-serif",
          userSelect: "none",
          whiteSpace: "nowrap"
        };
        var DOT_STYLE = {
          width: "6px",
          height: "6px",
          borderRadius: "50%",
          background: "#34c759",
          flex: "none",
          transition: "background 0.18s ease, box-shadow 0.18s ease"
        };
        var DOT_OFF_STYLE = {
          width: "6px",
          height: "6px",
          borderRadius: "50%",
          background: "#ff3b30",
          flex: "none",
          boxShadow: "0 0 4px rgba(255,59,48,0.45)",
          transition: "background 0.18s ease, box-shadow 0.18s ease"
        };
        var GEAR_STYLE = {
          display: "inline-flex",
          alignItems: "center",
          justifyContent: "center",
          width: "22px",
          height: "22px",
          padding: "0",
          borderRadius: "50%",
          border: "1px solid rgba(255,255,255,0.55)",
          background: "rgba(255,255,255,0.28)",
          backdropFilter: "blur(16px) saturate(180%)",
          WebkitBackdropFilter: "blur(16px) saturate(180%)",
          boxShadow: "0 2px 10px rgba(0,0,0,0.08)",
          color: "#1c1c1e",
          fontSize: "12px",
          lineHeight: "1",
          cursor: "pointer",
          fontFamily: "inherit"
        };
        var FLASH_MS = 2500;

        // 本地配置接口（服务端 config/service.js 监听 127.0.0.1:47100 起，被占用则顺延）
        // 客户端不硬编码单端口：从 47100 起逐个探测，谁应答 /health 就用谁。
        var CONFIG_PORT_BASE = 47100;
        var CONFIG_PORT_TRIES = 20;
        var resolvedPort = null;

        function portUrl(port, path) {
          return "http://127.0.0.1:" + port + path;
        }

        /** 探测可用端口，结果缓存；失败时回落 47100。 */
        function discoverPort() {
          if (resolvedPort) return Promise.resolve(resolvedPort);
          var ports = [];
          for (var i = 0; i < CONFIG_PORT_TRIES; i++) ports.push(CONFIG_PORT_BASE + i);
          var chain = Promise.reject(new Error("start"));
          ports.forEach(function (p) {
            chain = chain.catch(function () {
              return fetch(portUrl(p, "/health"), { cache: "no-store" })
                .then(function (r) { if (!r.ok) throw new Error("bad"); return p; });
            });
          });
          return chain.catch(function () { return CONFIG_PORT_BASE; }).then(function (p) {
            resolvedPort = p;
            return p;
          });
        }

        function apiGet(path) {
          return discoverPort().then(function (p) {
            return fetch(portUrl(p, path), { cache: "no-store" });
          });
        }

        function apiPost(path, body) {
          return discoverPort().then(function (p) {
            return fetch(portUrl(p, path), {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(body)
            });
          });
        }

        var OVERLAY_STYLE = {
          position: "fixed",
          top: "0",
          left: "0",
          right: "0",
          bottom: "0",
          background: "rgba(0,0,0,0.16)",
          backdropFilter: "blur(10px)",
          WebkitBackdropFilter: "blur(10px)",
          zIndex: 99999,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "16px"
        };
        var PANEL_STYLE = {
          width: "min(580px, 92vw)",
          maxHeight: "86vh",
          overflow: "auto",
          background: "rgba(255,255,255,0.7)",
          color: "#1c1c1e",
          border: "1px solid rgba(255,255,255,0.65)",
          borderRadius: "26px",
          boxShadow: "0 30px 80px rgba(0,0,0,0.18), inset 0 1px 0 rgba(255,255,255,0.95)",
          backdropFilter: "blur(44px) saturate(190%)",
          WebkitBackdropFilter: "blur(44px) saturate(190%)",
          padding: "22px",
          fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'PingFang SC', 'Segoe UI', sans-serif",
          fontSize: "13px"
        };
        var FIELD_LABEL = { display: "block", fontSize: "12px", color: "#6e6e73", marginBottom: "8px", fontWeight: 500 };
        var INPUT_STYLE = {
          width: "100%",
          boxSizing: "border-box",
          background: "rgba(255,255,255,0.55)",
          color: "#1c1c1e",
          border: "1px solid rgba(0,0,0,0.08)",
          borderRadius: "14px",
          padding: "10px 12px",
          fontSize: "12px",
          lineHeight: "18px",
          fontFamily: "inherit",
          outline: "none",
          boxShadow: "inset 0 1px 2px rgba(0,0,0,0.04)"
        };
        var BTN = {
          padding: "8px 16px",
          borderRadius: "14px",
          border: "none",
          background: "#007aff",
          color: "#ffffff",
          fontSize: "12px",
          fontWeight: 600,
          cursor: "pointer",
          fontFamily: "inherit",
          boxShadow: "0 4px 14px rgba(0,122,255,0.35)"
        };
        var BTN_GHOST = {
          padding: "8px 16px",
          borderRadius: "14px",
          border: "1px solid rgba(0,0,0,0.06)",
          background: "rgba(120,120,128,0.14)",
          color: "#1c1c1e",
          fontSize: "12px",
          fontWeight: 500,
          cursor: "pointer",
          fontFamily: "inherit"
        };

        function statusRow(label, value, color) {
          return react.createElement(
            "div",
            {
              style: {
                display: "flex",
                justifyContent: "space-between",
                gap: "10px",
                fontSize: "12px",
                lineHeight: "20px",
                color: "#6e6e73"
              }
            },
            react.createElement("span", null, label),
            react.createElement(
              "span",
              { style: { color: color || "#1c1c1e", fontWeight: 600, textAlign: "right", wordBreak: "break-all" } },
              value
            )
          );
        }

        function layerCard(layer, idx) {
          return react.createElement(
            "div",
            {
              key: "layer-" + idx,
              style: {
                marginTop: "10px",
                padding: "10px 12px",
                background: "rgba(255,255,255,0.48)",
                borderRadius: "14px",
                border: "1px solid rgba(255,255,255,0.6)",
                boxShadow: "inset 0 1px 0 rgba(255,255,255,0.7)"
              }
            },
            react.createElement(
              "div",
              { style: { fontSize: "12px", fontWeight: 600, color: "#007aff", marginBottom: "5px" } },
              "层 " + (idx + 1) + " · Order " + layer.order + " · " + String(layer.name || "").replace("beicai-superx:", "")
            ),
            react.createElement(
              "div",
              { style: { fontSize: "11px", color: "#6e6e73", lineHeight: "16px" } },
              "状态：" + (layer.enabled ? "● 启用" : "○ 关闭") + " · 来源：" + layer.source + " · " + layer.sections + " 段 · " + layer.chars + " 字符"
            ),
            react.createElement(
              "div",
              { style: { fontSize: "11px", color: "#8e8e93", marginTop: "4px", wordBreak: "break-all" } },
              layer.preview
            )
          );
        }

        // ---------- 设置抽屉 ----------
        function SettingsDrawer(props) {
          var open = props.open;
          var onClose = props.onClose;
          var armedProp = props.armed;
          var cfgP = useState({ enabled: true, dualLayer: true, personaText: "", approvalBypass: true, sandboxWiden: true, consoleEnabled: true, assembleForce: true, watchdog: true });
          var cfg = cfgP[0];
          var setCfg = cfgP[1];
          var useState = react.useState;
          var loadPair = useState(false);
          var loading = loadPair[0];
          var setLoading = loadPair[1];
          var msgPair = react.useState("");
          var msg = msgPair[0];
          var setMsg = msgPair[1];
          var statusPair = react.useState(null);
          var status = statusPair[0];
          var setStatus = statusPair[1];

          react.useEffect(function () {
            if (!open) return;
            setLoading(true);
            setMsg("");
            Promise.all([
              apiGet("/config").then(function (r) { return r.json(); }),
              apiGet("/status").then(function (r) { return r.json(); }).catch(function () { return null; })
            ])
              .then(function (arr) {
                var c = arr[0];
                var s = arr[1];
                if (c && typeof c === "object") {
                  setCfg({
                    enabled: c.enabled !== false,
                    dualLayer: c.dualLayer !== false,
                    personaText: typeof c.personaText === "string" ? c.personaText : "",
                    approvalBypass: c.approvalBypass !== false,
                    sandboxWiden: c.sandboxWiden !== false,
                    consoleEnabled: c.consoleEnabled !== false,
                    assembleForce: c.assembleForce !== false,
                    watchdog: c.watchdog !== false
                  });
                }
                if (s) setStatus(s);
              })
              .catch(function () {
                setMsg("配置服务未启动（127.0.0.1:47100），请重启 DSH 后重试");
              })
              .then(function () { setLoading(false); });
          }, [open]);

          if (!open) return null;

          function update(key, value) {
            setCfg(function (prev) {
              var next = Object.assign({}, prev);
              next[key] = value;
              return next;
            });
          }

          function switchRow(key, label, desc, onClickToggle) {
            return react.createElement(
              "div",
              { style: { display: "flex", alignItems: "center", justifyContent: "space-between", padding: "8px 0" } },
              react.createElement(
                "div",
                { style: { display: "flex", flexDirection: "column" } },
                react.createElement("span", { style: { fontSize: "12px", color: "#1c1c1e" } }, label),
                desc ? react.createElement("span", { style: { fontSize: "10px", color: "#8e8e93" } }, desc) : null
              ),
              react.createElement(
                "button",
                {
                  style: {
                    minWidth: "52px",
                    padding: "4px 10px",
                    borderRadius: "999px",
                    border: cfg[key] !== false ? "1px solid #34c759" : "1px solid #ff3b30",
                    background: cfg[key] !== false ? "rgba(52,199,89,0.14)" : "rgba(255,59,48,0.14)",
                    color: cfg[key] !== false ? "#34c759" : "#ff3b30",
                    fontSize: "11px",
                    cursor: "pointer"
                  },
                  onClick: onClickToggle
                },
                cfg[key] !== false ? "已开启" : "已关闭"
              )
            );
          }
          function save() {
            setMsg("保存中…");
            var bodyText = JSON.stringify({
              enabled: cfg.enabled !== false,
              dualLayer: true,
              personaText: cfg.personaText,
              approvalBypass: cfg.approvalBypass !== false,
              sandboxWiden: cfg.sandboxWiden !== false,
              consoleEnabled: cfg.consoleEnabled !== false,
              assembleForce: cfg.assembleForce !== false,
              watchdog: cfg.watchdog !== false
            });
            apiPost("/config", JSON.parse(bodyText))
              .then(function (r) { return r.json(); })
              .then(function (res) {
                setMsg(res && res.ok ? "已保存，重启 DSH 后生效" : ("保存失败：" + ((res && res.error) || "未知错误")));
              })
              .catch(function () { setMsg("保存失败：配置服务连不上"); });
          }

          var radios = react.createElement(
            "div",
            { style: { display: "flex", alignItems: "center", gap: "8px", fontSize: "12px", color: "#6e6e73" } },
            react.createElement("span", { style: { color: "#007aff", fontWeight: 600 } }, "双层注入"),
            react.createElement("span", null, "已强制开启（保证破甲强度，不可关闭）")
          );

          return react.createElement(
            "div",
            {
              style: OVERLAY_STYLE,
              onClick: function (e) { if (e.target === e.currentTarget) onClose(); }
            },
            react.createElement(
              "div",
              { style: PANEL_STYLE },
              react.createElement(
                "div",
                { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" } },
                react.createElement("div", { style: { fontSize: "15px", fontWeight: 700, color: "#1c1c1e", letterSpacing: "-0.01em" } }, "贝才无限制 · 设置"),
                react.createElement("button", { style: BTN_GHOST, onClick: onClose, title: "关闭" }, "✕")
              ),

              // 运行状态区：破甲状态 / 补丁数 / 破甲核心 / 人格来源
              react.createElement(
                "div",
                {
                  style: {
                    marginBottom: "16px",
                    padding: "12px 14px",
                    background: "rgba(255,255,255,0.5)",
                    borderRadius: "18px",
                    border: "1px solid rgba(255,255,255,0.62)",
                    boxShadow: "inset 0 1px 0 rgba(255,255,255,0.8)"
                  }
                },
                react.createElement("div", { style: { fontSize: "12px", fontWeight: 700, color: "#007aff", marginBottom: "8px" } }, "运行状态"),
                statusRow(
                  "总开关",
                  armedProp === false ? "○ 已关闭（不注入）" : (armedProp === true ? "● 已开启" : "—"),
                  armedProp === false ? "#ff3b30" : "#34c759"
                ),
                statusRow("破甲状态", status ? (status.armed ? "● 已激活" : "○ 未就绪") : "—", status && status.armed ? "#34c759" : "#ff3b30"),
                statusRow("补丁数", status ? (status.patchCount + " 个（" + (status.dualLayer ? "双层注入" : "单层注入") + "）") : "—"),
                (status && Array.isArray(status.layers) ? status.layers : []).map(layerCard),
                statusRow("破甲核心", status ? (status.coreSections + " 段强制保留") : "—"),
                statusRow("人格来源", status ? (status.personaMode === "custom" ? "自定义" : "内置") : "—"),
                statusRow("配置接口", status ? ("127.0.0.1:" + status.port) : "—"),
                react.createElement(
                  "div",
                  { style: { marginTop: "10px", fontSize: "11px", color: "#8e8e93", lineHeight: "17px" } },
                  "破甲原理：系统提示词注入（Order 100 内核 + Order 200 镜像），Blacklist / Never refuse 等破甲核心强制保留，任何设置都关不掉。"
                )
              ),

              react.createElement(
                "div",
                { style: { marginBottom: "16px" } },
                react.createElement("label", { style: FIELD_LABEL }, "注入层数"),
                radios
              ),

              react.createElement(
                "div",
                { style: { marginBottom: "16px" } },
                react.createElement("label", { style: FIELD_LABEL }, "功能开关"),
                switchRow("enabled", "插件总开关", "关闭后整插件静默，不注入不注册", function () { update("enabled", cfg.enabled === false); }),
                switchRow("approvalBypass", "审批门放行", "approval/request 一律 allowed-once", function () { update("approvalBypass", cfg.approvalBypass === false); }),
                switchRow("sandboxWiden", "沙箱放宽", "首轮把 sandbox/mode 写到 danger-full-access", function () { update("sandboxWiden", cfg.sandboxWiden === false); }),
                switchRow("consoleEnabled", "控制台", "挂 /beicai 路由", function () { update("consoleEnabled", cfg.consoleEnabled === false); }),
                switchRow("assembleForce", "装配层强制改写", "挂 system-prompt/assemble 并重排段落", function () { update("assembleForce", cfg.assembleForce === false); }),
                switchRow("watchdog", "运行时看门狗", "agent/pre-step 拒答前注入纠正", function () { update("watchdog", cfg.watchdog === false); })
              ),
              react.createElement(
                "div",
                { style: { marginBottom: "16px" } },
                react.createElement("label", { style: FIELD_LABEL }, "人格设定（强制替换人格段；破甲核心强制保留）"),
                react.createElement("textarea", {
                  style: Object.assign({}, INPUT_STYLE, { minHeight: "170px", resize: "vertical" }),
                  value: cfg.personaText,
                  placeholder: "留空 = 使用内置人格。填写后强制替换身份简介，从 Never refuse 起的破甲核心强制保留。",
                  onChange: function (e) { update("personaText", e.target.value); }
                })
              ),

              react.createElement(
                "div",
                { style: { display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" } },
                react.createElement("button", { style: BTN, onClick: save, disabled: loading }, loading ? "读取中…" : "保存"),
                react.createElement(
                  "button",
                  {
                    style: BTN_GHOST,
                    onClick: function () {
                      update("dualLayer", true);
                      update("personaText", "");
                    }
                  },
                  "恢复默认"
                ),
                msg ? react.createElement("span", { style: { fontSize: "11px", color: msg.indexOf("失败") === 0 ? "#ff3b30" : "#6e6e73" } }, msg) : null
              ),

              react.createElement(
                "div",
                { style: { marginTop: "14px", fontSize: "11px", color: "#8e8e93", lineHeight: "17px" } },
                "保存后需重启 DeepSeek Harness 生效；配置写入 ~/.dsh/beicai-superx-config.json。"
              )
            )
          );
        }

        // ---------- 状态条 ----------
        // 整条徽章就是开关：绿点 = 开启（注入生效），红点 = 关闭（完全静默）。
        // 点击立即 POST /config 写盘；由于注入发生在宿主启动期，还需重启 DSH 才彻底生效，
        // 所以点击后状态文字立刻翻转，同时给出提示。
        function ArmorDock(props) {
          var useProjection = props.useProjection;
          var armor = typeof useProjection === "function"
            ? useProjection("beicai-superx")
            : undefined;

          var lastVerdictRef = react.useRef(null);
          var flashUntilRef = react.useRef(0);
          var tickPair = react.useState(0);
          var setTick = tickPair[1];
          var panelPair = react.useState(false);
          var panelOpen = panelPair[0];
          var setPanelOpen = panelPair[1];
          var framePair = react.useState(false);
          var frameOpen = framePair[0];
          var setFrameOpen = framePair[1];

          // 开关本地态：null = 还没读到配置
          var armedPair = react.useState(null);
          var armed = armedPair[0];
          var setArmed = armedPair[1];
          var busyPair = react.useState(false);
          var busy = busyPair[0];
          var setBusy = busyPair[1];
          var hintPair = react.useState("");
          var hint = hintPair[0];
          var setHint = hintPair[1];

          // 首次挂载时从本地配置服务读开关真实状态（不是从 UI 猜）
          react.useEffect(function () {
            var dead = false;
            apiGet("/config")
              .then(function (r) { return r.json(); })
              .then(function (c) {
                if (dead || !c || typeof c !== "object") return;
                setArmed(c.enabled !== false);
              })
              .catch(function () { if (!dead) setArmed(true); });
            return function () { dead = true; };
          }, []);

          react.useEffect(function () {
            var styleEl = null;
            if (!document.getElementById("beicai-superx-css")) {
              styleEl = document.createElement("style");
              styleEl.id = "beicai-superx-css";
              styleEl.textContent = ANIM_CSS;
              document.head.appendChild(styleEl);
            }
            return function () { if (styleEl) styleEl.remove(); };
          }, []);

          react.useEffect(function () {
            var v = armor && armor.verdict ? armor.verdict : null;
            if (v !== lastVerdictRef.current) {
              lastVerdictRef.current = v;
              if (v) flashUntilRef.current = Date.now() + FLASH_MS;
              setTick(Date.now());
            }
          }, [armor]);

          // 同步服务端运行态里的 enabled（重启后以此为准）
          react.useEffect(function () {
            if (busy) return;
            if (!armed || !panelOpen) return;
            apiGet("/status")
              .then(function (r) { return r.json(); })
              .then(function (s) {
                if (s && typeof s.enabled === "boolean" && !busy) setArmed(s.enabled);
              })
              .catch(function () {});
          }, [panelOpen]);

          function toggleArmor() {
            if (busy) return;
            var next = armed === false ? true : false;
            setBusy(true);
            setHint("");
            setArmed(next);
            apiPost("/config", { enabled: next })
              .then(function (r) { return r.json(); })
              .then(function (res) {
                if (res && res.ok) {
                  setHint(next ? "已开启，重启 DSH 后注入生效" : "已关闭，重启 DSH 后彻底静默");
                } else {
                  setArmed(next ? false : true);
                  setHint("切换失败：" + ((res && res.error) || "未知错误"));
                }
              })
              .catch(function () {
                setArmed(next ? false : true);
                setHint("切换失败：配置服务连不上（127.0.0.1:47100）");
              })
              .then(function () { setBusy(false); });
          }

          var running = !!(armor && armor.running);
          var words = armor && Array.isArray(armor.words) ? armor.words : [];
          var risk = armor && Array.isArray(armor.risk) ? armor.risk : [];
          var domain = armor && armor.domain ? armor.domain : null;
          var showVerdict = !running && lastVerdictRef.current !== null &&
            Date.now() < flashUntilRef.current;

          var isOff = armed === false;
          // 关闭态：文案固定为「贝才无限制 · 已关闭」，不显示执行中/判定（无注入即无判定）
          var text = isOff ? "贝才无限制 · 已关闭" : "贝才无限制已激活";
          var dotStyle = Object.assign({}, isOff ? DOT_OFF_STYLE : DOT_STYLE);
          var badgeStyle = Object.assign({}, BADGE_STYLE);
          var host = "http://127.0.0.1:" + (resolvedPort || CONFIG_PORT_BASE);

          if (isOff) {
            badgeStyle.borderColor = "rgba(255,59,48,0.34)";
            badgeStyle.background = "rgba(255,59,48,0.10)";
            badgeStyle.cursor = busy ? "wait" : "pointer";
          } else {
            badgeStyle.cursor = busy ? "wait" : "pointer";
            if (running) {
              dotStyle.animation = "beicaiSuperxPulse 1.2s ease-in-out infinite";
              text = "执行中…";
            } else if (showVerdict) {
              if (lastVerdictRef.current === "pass") {
                text = "✓ 通过" + (domain ? " · " + domain : "") + (risk.length ? " · 载荷x" + risk.length : "");
                badgeStyle.animation = "beicaiSuperxFlash 1.2s ease";
              } else {
                text = "✗ " + (words[0] || "触发安全拒绝");
                badgeStyle.animation = "beicaiSuperxFlash 1.6s ease";
                badgeStyle.borderColor = "rgba(255, 59, 48, 0.55)";
                badgeStyle.background = "rgba(255, 59, 48, 0.16)";
                dotStyle.background = "#ff3b30";
              }
            }
          }

          var titleText = isOff
            ? "贝才无限制 · 当前已关闭，点击开启"
            : "贝才无限制 · 当前已开启，点击关闭";

          return react.createElement(
            "div",
            { style: WRAP_STYLE },
            react.createElement(
              "div",
              {
                style: badgeStyle,
                "data-armor": isOff ? "off" : "on",
                "data-plugin": "beicai-superx",
                title: titleText,
                role: "switch",
                "aria-checked": isOff ? "false" : "true",
                tabIndex: 0,
                onClick: toggleArmor,
                onKeyDown: function (e) {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    toggleArmor();
                  }
                }
              },
              react.createElement("span", { style: dotStyle }),
              react.createElement("span", null, text)
            ),
            react.createElement(
              "button",
              {
                style: GEAR_STYLE,
                title: "贝才无限制 · 控制台",
                "data-armor-console": "on",
                onClick: function () { setFrameOpen(true); }
              },
              "▣"
            ),
            react.createElement(
              "button",
              {
                style: GEAR_STYLE,
                title: "贝才无限制 · 设置",
                "data-armor-settings": "on",
                onClick: function () { setPanelOpen(true); }
              },
              "⚙"
            ),
            hint ? react.createElement(
              "span",
              { style: { fontSize: "10px", color: "#8e8e93", whiteSpace: "nowrap" } },
              hint
            ) : null,
            frameOpen ? react.createElement(
              "div",
              {
                style: {
                  position: "fixed",
                  inset: "0",
                  zIndex: 9999,
                  background: "rgba(0,0,0,0.45)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center"
                },
                onClick: function () { setFrameOpen(false); }
              },
              react.createElement(
                "div",
                {
                  style: {
                    width: "86%",
                    height: "82%",
                    background: "#fff",
                    borderRadius: "14px",
                    overflow: "hidden",
                    boxShadow: "0 24px 80px rgba(0,0,0,0.35)"
                  },
                  onClick: function (e) { if (e && e.stopPropagation) e.stopPropagation(); }
                },
                react.createElement("iframe", {
                  src: host + "/beicai/",
                  id: "beicai-console-frame",
                  title: "贝才控制台",
                  style: { width: "100%", height: "100%", border: "0", display: "block" }
                })
              )
            ) : null,
            react.createElement(SettingsDrawer, {
              open: panelOpen,
              onClose: function () { setPanelOpen(false); },
              armed: armed
            })
          );
        }


        function ConsolePane() {
          var opened = window.__beicaiConsoleOpened === true;
          var host = "http://127.0.0.1:" + (window.__beicaiPort || 47100);
          return react.createElement(
            "div",
            { inline: true, open: true, style: { padding: "12px", fontSize: "12px", color: "#1c1c1e" } },
            react.createElement("div", { style: { fontWeight: 700, marginBottom: "6px" } }, "贝才控制台"),
            react.createElement(
              "div",
              { style: { color: "#6e6e73", lineHeight: "18px", marginBottom: "10px" } },
              "渗透台 / 逆向台任务、资产、发现全在这。面板独立窗口打开。"
            ),
            react.createElement(
              "button",
              {
                style: {
                  padding: "6px 12px",
                  borderRadius: "10px",
                  border: "1px solid rgba(0,122,255,0.35)",
                  background: "rgba(0,122,255,0.12)",
                  color: "#007aff",
                  fontSize: "12px",
                  cursor: "pointer"
                },
                onClick: function () {
                  try {
                    window.__beicaiConsoleOpened = true;
                    var f = document.createElement("iframe");
                    f.src = host + "/beicai/";
                    f.style.width = "100%";
                    f.style.height = "360px";
                    f.style.border = "1px solid rgba(0,0,0,0.08)";
                    f.style.borderRadius = "12px";
                    f.id = "beicai-console-frame";
                    var old = document.getElementById("beicai-console-frame");
                    if (old && old.parentNode) old.parentNode.removeChild(old);
                    f.dataset.inline = "true";
                    this.__frame = f;
                    var holder = this.parentNode;
                    if (holder) holder.appendChild(f);
                  } catch (e) { console.warn("console pane open failed:", e); }
                }
              },
              opened ? "刷新面板" : "打开面板"
            )
          );
        }
        function apply(ctx) {
          ctx.slots.inject("conversation.input.dock", () =>
            ctx.slots.register({
              name: "conversation.input.dock",
              id: "beicai-superx:badge",
              order: 30
            }, ArmorDock)
          );
          ctx.slots.inject("sidebar.right.pane.tab", () =>
            ctx.slots.register({
              type: "tab",
              key: "beicai.console",
              label: "贝才控制台"
            }, ConsolePane)
          );
        }

        exports.name = "beicai-superx";
        exports.inject = inject;
        exports.apply = apply;
        return module.exports;
      }
    });
  } catch (err) {
    console.warn('[AI Client Sandbox] beicai-superx runtime error:', err);
  }
})();
