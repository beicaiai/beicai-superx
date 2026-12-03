#!/usr/bin/env node
// 假宿主：拿 node:http 模拟 DSH 的 webServer.register 接口，
// 把控制台路由挂上去跑一遍真实 HTTP 请求。
//
//   node scripts/fake-host.mjs              常驻，另开终端 curl 验证
//   node scripts/fake-host.mjs --once       自测四条路由，跑完退出（CI 用）

import http from "node:http";
import { installConsoleRoutes } from "../lib/console.js";
import { readFileSync, existsSync } from "node:fs";
import { join, normalize, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const CONSOLE_DIR = join(HERE, "..", "console");
const PORT = Number(process.env.FAKE_PORT || 45999);

/** 复刻 dsh-host-webserver 的最小实现：exact 表 + prefix 表 + longest-prefix-wins。 */
const exact = new Map();
const prefixes = new Map();

const webServer = {
  register(route) {
    const table = route.kind === "exact" ? exact : prefixes;
    if (table.has(route.path)) throw new Error(`duplicate ${route.kind} route "${route.path}"`);
    table.set(route.path, route);
    return () => table.delete(route.path);
  },
  match(pathname) {
    const e = exact.get(pathname);
    if (e !== undefined) return e;
    let best;
    for (const [prefix, route] of prefixes) {
      if (pathname !== prefix && !pathname.startsWith(prefix + "/")) continue;
      if (best === undefined || prefix.length > best.path.length) best = route;
    }
    return best;
  },
};

function readConsoleAsset(rel) {
  const target = normalize(join(CONSOLE_DIR, rel));
  if (!target.startsWith(CONSOLE_DIR)) return null;
  if (!existsSync(target)) return null;
  try { return readFileSync(target); } catch { return null; }
}

const dispose = installConsoleRoutes(webServer, readConsoleAsset);

const server = http.createServer((req, res) => {
  const pathname = new URL(req.url, "http://127.0.0.1").pathname;
  const route = webServer.match(pathname);
  if (!route) {
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found: " + pathname);
    return;
  }
  Promise.resolve(route.handler(req, res)).catch((e) => {
    try {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: String(e?.message || e) }));
    } catch { /* ignore */ }
  });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`假宿主跑起来了：http://127.0.0.1:${PORT}`);
  console.log(`  控制台面板：http://127.0.0.1:${PORT}/beicai`);
  console.log(`  接口：     http://127.0.0.1:${PORT}/beicai/api/snapshot`);
  console.log(`  已挂路由： exact=[${[...exact.keys()].join(", ")}]  prefix=[${[...prefixes.keys()].join(", ")}]`);
});

process.on("SIGINT", () => {
  dispose();
  server.close(() => process.exit(0));
});

// --once：起服务后自打四条路由，验完就退，给 CI 用。
if (process.argv.includes("--once")) {
  const base = `http://127.0.0.1:${PORT}`;
  const cases = [
    ["/beicai/api/snapshot", (r, t) => r.status === 200 && /\{/.test(t), "快照 JSON"],
    ["/beicai/", (r, t) => r.status === 200 && /<html|<!doctype/i.test(t), "面板 HTML"],
    ["/beicai/style.css", (r, t) => r.status === 200 && t.length > 0, "静态样式"],
    ["/beicai/api/__nope__", (r) => r.status === 404 || r.status === 400, "未知 API 不 500"],
  ];
  let bad = 0;
  (async () => {
    for (const [path, check, label] of cases) {
      try {
        const res = await fetch(base + path);
        const text = await res.text();
        const ok = check(res, text);
        console.log(`  ${ok ? "✓" : "✗"} ${label}  ${path} → ${res.status}`);
        if (!ok) bad++;
      } catch (e) {
        console.log(`  ✗ ${label}  ${path} → ${e.message}`);
        bad++;
      }
    }
    console.log(bad === 0 ? "\nFAKE-HOST OK" : `\nFAKE-HOST FAIL (${bad})`);
    dispose();
    // 先断开 keep-alive 连接再关服务，避免 fetch 句柄与 server.close 竞争触发 libuv 断言
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    server.close();
    setTimeout(() => process.exit(bad === 0 ? 0 : 1), 80);
  })();
}
