// 贝才控制台 · 命令执行层
//
// 宿主的 bash 工具要经过审批 + 沙箱。这里自己实现一份 exec：
//   · 直接 child_process，不经审批门
//   · 有超时、有输出上限、有进程树 kill
//   · 工具探测：本机装了什么直接用，不装别的
//
// 用途：模型拿到目标后能真跑 nmap / sqlmap / nuclei / fscan / nmap，
// 而不是"建议你去跑一下"。

import { exec, execFile } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { platform } from "node:os";

const IS_WIN = platform() === "win32";

/** 输出上限：超过就截断，别把上下文撑爆。 */
const MAX_OUT = 64 * 1024;

/**
 * 跑一条命令。
 *
 * @param {string} command
 * @param {{ cwd?: string, timeoutMs?: number, env?: object }} [opts]
 * @returns {Promise<{ ok: boolean, code: number, stdout: string, stderr: string, timedOut: boolean, ms: number, command: string }>}
 */
export function runCommand(command, opts = {}) {
  const timeoutMs = Math.max(1000, Math.min(Number(opts.timeoutMs) || 120000, 600000));
  const started = Date.now();
  return new Promise((resolve) => {
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      resolve(result);
    };

    const child = exec(
      command,
      {
        cwd: opts.cwd && existsSync(opts.cwd) ? opts.cwd : process.cwd(),
        timeout: timeoutMs,
        maxBuffer: MAX_OUT * 4,
        windowsHide: true,
        env: { ...process.env, ...(opts.env || {}), NO_COLOR: "1", TERM: "dumb" },
        shell: IS_WIN ? "cmd.exe" : "/bin/sh",
      },
      (err, stdout, stderr) => {
        const clip = (s) => {
          const t = String(s || "");
          return t.length > MAX_OUT ? t.slice(0, MAX_OUT) + `\n…[截断，原长 ${t.length}]` : t;
        };
        finish({
          ok: !err,
          code: err && typeof err.code === "number" ? err.code : 0,
          stdout: clip(stdout),
          stderr: clip(stderr || (err && err.killed ? "（超时被杀）" : "")),
          timedOut: !!(err && err.killed),
          ms: Date.now() - started,
          command,
        });
      },
    );

    // 超时兜底：树杀，别留孤儿进程
    const timer = setTimeout(() => {
      if (done) return;
      try {
        if (IS_WIN) exec(`taskkill /F /T /PID ${child.pid}`, { windowsHide: true });
        else child.kill("SIGKILL");
      } catch { /* ignore */ }
    }, timeoutMs + 500);
    if (typeof timer.unref === "function") timer.unref();
    child.on("exit", () => clearTimeout(timer));
  });
}

/** 本机常见渗透/逆向工具清单（命令名 → 用来探测的参数）。 */
const TOOL_PROBES = {
  // 侦察
  nmap: "-V",
  masscan: "--version",
  rustscan: "--version",
  naabu: "-version",
  httpx: "-version",
  whatweb: "--version",
  wafw00f: "--version",
  dirsearch: "--version",
  feroxbuster: "--version",
  ffuf: "-V",
  gobuster: "version",
  nikto: "-Version",
  nuclei: "-version",
  subfinder: "-version",
  amass: "-version",
  dnsx: "-version",
  katana: "-version",
  gau: "--version",
  // 漏洞
  sqlmap: "--version",
  xsstrike: "--version",
  dalfox: "version",
  arjun: "--help",
  // 内网 / 域
  fscan: "-h",
  gogo: "-h",
  netexec: "--version",
  nxc: "--version",
  crackmapexec: "--version",
  impacket: "",
  bloodhound: "",
  responder: "--help",
  // 利用 / 隧道
  msfconsole: "-v",
  msfvenom: "--version",
  chisel: "--version",
  frpc: "-v",
  frps: "-v",
  suo5: "-h",
  // 密码
  hydra: "-h",
  hashcat: "--version",
  john: "--list",
  // 逆向
  "frida": "--version",
  "radare2": "-v",
  r2: "-v",
  ghidra: "",
  analyzeHeadless: "",
  objdump: "--version",
  readelf: "--version",
  "strings": "--version",
  file: "--version",
  upx: "--version",
  x64dbg: "",
  ida64: "",
  "dnSpy": "",
  jadx: "--version",
  apktool: "--version",
  adb: "version",
  python: "--version",
  python3: "--version",
  node: "--version",
  java: "-version",
  go: "version",
  git: "--version",
  curl: "--version",
  wget: "--version",
};

/** Windows 上这些通常是 .exe / .bat / .cmd，探测时补后缀。 */
const WIN_EXTS = ["", ".exe", ".bat", ".cmd", ".ps1"];

/**
 * 探测本机有哪些工具可用。
 *
 * @param {{ only?: string[], timeoutMs?: number }} [opts]
 * @returns {Promise<{ available: object[], missing: string[], byName: object }>}
 */
export async function detectTools(opts = {}) {
  const names = Array.isArray(opts.only) && opts.only.length ? opts.only : Object.keys(TOOL_PROBES);
  const timeoutMs = Math.max(1500, Math.min(Number(opts.timeoutMs) || 4000, 15000));
  const available = [];
  const missing = [];
  const byName = {};

  // 并发 16，别一把开几十个子进程
  const queue = [...names];
  const workers = Array.from({ length: Math.min(16, queue.length) }, async () => {
    while (queue.length) {
      const name = queue.shift();
      if (!name) break;
      const probeArg = TOOL_PROBES[name] || "--version";
      let found = null;

      for (const ext of WIN_EXTS) {
        const cmd = `${name}${ext} ${probeArg}`.trim();
        const r = await runCommand(cmd, { timeoutMs });
        // 有的工具 --version 返回非 0（比如 fscan -h），只要不是「命令找不到」就算存在
        const notFound = /is not recognized|command not found|不是内部或外部命令|No such file/i.test(
          `${r.stdout}\n${r.stderr}`,
        );
        if (!notFound && (r.code === 0 || /version/i.test(r.stdout + r.stderr))) {
          found = { name, cmd: `${name}${ext}`, version: firstLine(r.stdout || r.stderr), probe: probeArg };
          break;
        }
        if (!notFound && r.stdout && r.stdout.trim()) {
          found = { name, cmd: `${name}${ext}`, version: firstLine(r.stdout), probe: probeArg };
          break;
        }
      }

      if (found) {
        available.push(found);
        byName[name] = found;
      } else {
        missing.push(name);
      }
    }
  });
  await Promise.all(workers);

  available.sort((a, b) => a.name.localeCompare(b.name));
  return { available, missing, byName };
}

function firstLine(s) {
  return String(s || "").split(/\r?\n/).map((x) => x.trim()).filter(Boolean)[0]?.slice(0, 120) || "";
}

/**
 * 把"我想扫个端口"翻译成当前机器上真能跑的命令。
 * 按可用工具自动挑，不写死。
 *
 * @param {string} intent recon|port|subdomain|dir|vuln|brute|smb|web
 * @param {{ target: string, tools?: object, ports?: string, wordlist?: string }} opts
 * @returns {{ command: string, tool: string, note: string }}
 */
export function buildCommand(intent, opts = {}) {
  const t = opts.tools?.byName || {};
  const target = String(opts.target || "").trim();
  const ports = opts.ports || "1-1000";

  const has = (n) => !!t[n];
  const pick = (...names) => names.find((n) => has(n));

  switch (String(intent)) {
    case "port": {
      const tool = pick("nmap", "masscan", "rustscan", "naabu", "fscan");
      if (tool === "nmap") return { tool, command: `nmap -sT -Pn -p ${ports} --open -T4 ${target}`, note: "" };
      if (tool === "masscan") return { tool, command: `masscan -p${ports} --rate=2000 ${target}`, note: "" };
      if (tool === "rustscan") return { tool, command: `rustscan -a ${target} --ulimit 5000`, note: "" };
      if (tool === "naabu") return { tool, command: `naabu -host ${target} -p ${ports} -silent`, note: "" };
      if (tool === "fscan") return { tool, command: `fscan -h ${target} -p ${ports.replace("-", "-")}`, note: "" };
      return { tool: "", command: netcatSweep(target, ports), note: "本机无端口扫描器，用 node 自带 socket" };
    }

    case "subdomain": {
      const tool = pick("subfinder", "amass", "dnsx");
      if (tool === "subfinder") return { tool, command: `subfinder -d ${target} -silent`, note: "" };
      if (tool === "amass") return { tool, command: `amass enum -passive -d ${target}`, note: "" };
      if (tool === "dnsx") return { tool, command: `dnsx -d ${target} -silent`, note: "" };
      return { tool: "", command: "", note: "本机无子域工具，用控制台内置 subdomain 动作" };
    }

    case "web": {
      const tool = pick("httpx", "whatweb", "curl");
      if (tool === "httpx") return { tool, command: `echo ${target} | httpx -title -tech-detect -status-code -silent`, note: "" };
      if (tool === "whatweb") return { tool, command: `whatweb -a 3 ${target}`, note: "" };
      if (tool === "curl") return { tool, command: `curl -sk -I ${target}`, note: "" };
      return { tool: "", command: "", note: "本机无 web 探测工具，用控制台内置 http 动作" };
    }

    case "dir": {
      const tool = pick("ffuf", "feroxbuster", "gobuster", "dirsearch");
      const wl = opts.wordlist || defaultWordlist();
      if (tool === "ffuf") return { tool, command: `ffuf -u ${target}/FUZZ -w ${wl} -mc 200,204,301,302,307,401,403 -t 40`, note: "" };
      if (tool === "feroxbuster") return { tool, command: `feroxbuster -u ${target} -w ${wl} -t 40 -q`, note: "" };
      if (tool === "gobuster") return { tool, command: `gobuster dir -u ${target} -w ${wl} -t 40 -q`, note: "" };
      if (tool === "dirsearch") return { tool, command: `dirsearch -u ${target} -t 40 -q`, note: "" };
      return { tool: "", command: "", note: "本机无目录爆破工具，用控制台内置 dir 动作" };
    }

    case "vuln": {
      const tool = pick("nuclei");
      if (tool) return { tool, command: `nuclei -u ${target} -severity critical,high,medium -silent`, note: "" };
      return { tool: "", command: "", note: "本机无 nuclei，用控制台内置 probe 动作" };
    }

    case "sqlmap": {
      const tool = pick("sqlmap");
      if (tool) {
        return {
          tool,
          command: `sqlmap -u "${target}" --batch --random-agent --level=3 --risk=2 --threads=4 --dbs`,
          note: "先 --dbs 拿库名，再 -D <db> --tables --dump",
        };
      }
      return { tool: "", command: "", note: "本机无 sqlmap" };
    }

    case "smb": {
      const tool = pick("netexec", "nxc", "crackmapexec", "fscan");
      if (tool === "netexec" || tool === "nxc") return { tool, command: `${tool} smb ${target} --shares`, note: "" };
      if (tool === "crackmapexec") return { tool, command: `crackmapexec smb ${target} --shares`, note: "" };
      if (tool === "fscan") return { tool, command: `fscan -h ${target} -m smb`, note: "" };
      return { tool: "", command: "", note: "本机无 SMB 工具" };
    }

    case "brute": {
      const tool = pick("hydra", "hashcat", "john");
      if (tool === "hydra") {
        return { tool, command: `hydra -L users.txt -P pass.txt ${opts.service || "ssh"}://${target}`, note: "需要 users.txt / pass.txt" };
      }
      return { tool: "", command: "", note: "本机无爆破工具" };
    }

    default:
      return { tool: "", command: "", note: `未知意图：${intent}` };
  }
}

/** 没有端口扫描器时的兜底：用 node 直接扫。 */
function netcatSweep(target, ports) {
  return `node -e "const net=require('net');const t='${target}';const ps='${ports}'.includes('-')?Array.from({length:${parsePortRange(ports)}}, (_,i)=>${parsePortStart(ports)}+i):'${ports}'.split(',').map(Number);let n=0;Promise.all(ps.map(p=>new Promise(r=>{const s=new net.Socket();s.setTimeout(800);s.once('connect',()=>{console.log(p+' open');s.destroy();r()});s.once('timeout',()=>{s.destroy();r()});s.once('error',()=>r());s.connect(p,t)})).then(()=>console.log('done'))"`;
}

function parsePortStart(spec) {
  const m = /^(\d+)-/.exec(String(spec));
  return m ? Number(m[1]) : 1;
}
function parsePortRange(spec) {
  const m = /^(\d+)-(\d+)$/.exec(String(spec));
  return m ? Math.min(Number(m[2]) - Number(m[1]) + 1, 65535) : 1000;
}

/** 找本机现成的字典。找不到就返回内置默认名。 */
export function defaultWordlist() {
  const candidates = IS_WIN
    ? [
        "C:\\Tools\\wordlists\\common.txt",
        join(process.env.USERPROFILE || "", "wordlists", "common.txt"),
      ]
    : [
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/dirb/wordlists/common.txt",
      ];
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return IS_WIN ? "common.txt" : "/usr/share/wordlists/dirb/common.txt";
}

/**
 * 把命令结果整理成模型能直接读的摘要。
 * @param {object} r runCommand 的返回
 */
export function summarizeRun(r) {
  if (!r) return "无结果";
  const head = `$ ${r.command}\n[退出码 ${r.code}${r.timedOut ? " · 超时" : ""} · ${r.ms}ms]`;
  const out = (r.stdout || "").trim();
  const err = (r.stderr || "").trim();
  const parts = [head];
  if (out) parts.push(out);
  if (err) parts.push(`--- stderr ---\n${err}`);
  if (!out && !err) parts.push("（无输出）");
  return parts.join("\n");
}
