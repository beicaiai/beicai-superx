// 贝才控制台 · 逆向台内核（P0–P5）
//
// 纯 Node 实现，不往盘上装东西：
//   P0 目标识别：magic、架构、位宽、入口、节表、导入表、加壳启发
//   P1 静态初筛：字符串提取 + 分类（URL/路径/密钥/错误信息/加密常量）
//   P2 反编译：PE 导出/导入符号、节区熵、可疑 API 调用组合（这里给"能定位"的清单）
//   P3 动态验证：Frida / x64dbg / Ghidra 脚本模板按目标生成
//   P4 协议还原：从字符串和常量里推协议字段
//   P5 报告：目标分析卡
//
// 真实的 PE 解析器是从零写的 —— DOS 头、NT 头、可选头、节表、导入表、导出表。

import { readFileSync, statSync, readdirSync, existsSync } from "node:fs";
import { join, extname, basename } from "node:path";
import { createHash } from "node:crypto";

/* ───────────────────────── P0 目标识别 ───────────────────────── */

const MAGIC = [
  { sig: [0x4d, 0x5a], name: "PE (DOS/Windows)", plat: "pe" },
  { sig: [0x7f, 0x45, 0x4c, 0x46], name: "ELF (Linux/Unix)", plat: "elf" },
  { sig: [0xca, 0xfe, 0xba, 0xbe], name: "Mach-O (macOS fat)", plat: "macho" },
  { sig: [0xcf, 0xfa, 0xed, 0xfe], name: "Mach-O 64 (LE)", plat: "macho" },
  { sig: [0xce, 0xfa, 0xed, 0xfe], name: "Mach-O 32 (LE)", plat: "macho" },
  { sig: [0x50, 0x4b, 0x03, 0x04], name: "ZIP / APK / JAR / DOCX", plat: "zip" },
  { sig: [0x1f, 0x8b], name: "gzip", plat: "archive" },
  { sig: [0x37, 0x7a, 0xbc, 0xaf], name: "7z", plat: "archive" },
  { sig: [0x52, 0x61, 0x72, 0x21], name: "RAR", plat: "archive" },
  { sig: [0x89, 0x50, 0x4e, 0x47], name: "PNG", plat: "image" },
  { sig: [0xff, 0xd8, 0xff], name: "JPEG", plat: "image" },
  { sig: [0x64, 0x65, 0x78, 0x0a], name: "Dalvik DEX (Android)", plat: "dex" },
  { sig: [0xd0, 0xcf, 0x11, 0xe0], name: "OLE2 (MSI/DOC/XLS)", plat: "ole" },
];

/** 已知加壳器特征：节名 + 字符串。 */
const PACKERS = [
  { name: "UPX", sections: [".UPX0", ".UPX1", ".UPX2"], strings: ["UPX!"], entropy: 7.2 },
  { name: "Themida", sections: [".themida", ".winlice"], strings: ["Themida", "WinLicense"], entropy: 7.0 },
  { name: "VMProtect", sections: [".vmp0", ".vmp1", ".vmp2"], strings: ["VMProtect"], entropy: 7.0 },
  { name: "Enigma", sections: [".enigma1", ".enigma2"], strings: ["Enigma protector"], entropy: 6.8 },
  { name: "ASPack", sections: [".aspack", ".adata"], strings: ["ASPack"], entropy: 7.0 },
  { name: "PECompact", sections: ["PEC2", "PECompact2"], strings: ["PECompact"], entropy: 7.0 },
  { name: "MPRESS", sections: [".MPRESS1", ".MPRESS2"], strings: ["MPRESS"], entropy: 7.0 },
  { name: "Obsidium", sections: [".obsidium"], strings: ["Obsidium"], entropy: 7.0 },
  { name: "Alienyze", sections: [".alienyze"], strings: ["Alienyze"], entropy: 7.0 },
  { name: "MoleBox", sections: [".mbox"], strings: ["MoleBox"], entropy: 7.0 },
  { name: "PyInstaller", sections: [], strings: ["PYZ-00.pyz", "MEI\x0c\x0b\x0a\x0b\x0e"], entropy: 0 },
  { name: "Electron/asar", sections: [], strings: ["app.asar", "electron.asar", "ELECTRON_RUN_AS_NODE"], entropy: 0 },
  { name: ".NET", sections: [], strings: ["mscoree.dll", "BSJB", "_CorExeMain"], entropy: 0 },
  { name: "Go (static)", sections: [], strings: ["Go build ID", "runtime.main", "go1."], entropy: 0 },
  { name: "Rust (static)", sections: [], strings: ["rust_eh_personality", "core::panicking"], entropy: 0 },
];

/** 香农熵，0–8。> 7.2 基本可以怀疑加密/压缩。 */
export function entropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const freq = new Array(256).fill(0);
  const step = buf.length > 4 * 1024 * 1024 ? Math.ceil(buf.length / (4 * 1024 * 1024)) : 1;
  let n = 0;
  for (let i = 0; i < buf.length; i += step) {
    freq[buf[i]] += 1;
    n += 1;
  }
  let h = 0;
  for (const f of freq) {
    if (f === 0) continue;
    const p = f / n;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}

/** 按 magic 认类型。 */
export function sniffType(buf) {
  if (!buf || buf.length < 4) return { name: "unknown", plat: "unknown" };
  for (const m of MAGIC) {
    if (m.sig.every((b, i) => buf[i] === b)) {
      // PE 要再看 MZ 后的 PE 签名
      if (m.plat === "pe" && buf.length > 0x40) {
        const peOff = buf.readUInt32LE(0x3c);
        if (peOff + 4 <= buf.length && buf.readUInt32LE(peOff) === 0x00004550) {
          return { name: m.name, plat: "pe", peOffset: peOff };
        }
        return { name: "DOS MZ (无 PE 头)", plat: "dos" };
      }
      return { name: m.name, plat: m.plat };
    }
  }
  return { name: "raw binary", plat: "unknown" };
}

/** 解析 PE：架构、位宽、入口、节表、导入表、导出表。 */
export function parsePE(buf) {
  const out = { kind: "pe", arch: "", bits: 0, entry: "", sections: [], imports: [], exports: [], subsystem: "", timestamp: 0 };
  if (!buf || buf.length < 0x40) return out;
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff + 24 > buf.length) return out;
  if (buf.readUInt32LE(peOff) !== 0x00004550) return out;

  const machine = buf.readUInt16LE(peOff + 4);
  const numSections = buf.readUInt16LE(peOff + 6);
  out.timestamp = buf.readUInt32LE(peOff + 8);
  const optSize = buf.readUInt16LE(peOff + 20);
  const optOff = peOff + 24;
  if (optOff + 2 > buf.length) return out;
  const magic = buf.readUInt16LE(optOff);

  const is64 = magic === 0x20b;
  out.bits = is64 ? 64 : magic === 0x10b ? 32 : 0;
  out.arch =
    machine === 0x014c ? "x86" :
    machine === 0x8664 ? "x64" :
    machine === 0xaa64 ? "arm64" :
    machine === 0x01c0 ? "arm" :
    machine === 0x0200 ? "ia64" :
    `machine_0x${machine.toString(16)}`;

  const addrEntryOff = optOff + 16;
  if (addrEntryOff + 4 <= buf.length) {
    out.entry = "0x" + buf.readUInt32LE(addrEntryOff).toString(16);
  }
  if (optOff + 70 <= buf.length) {
    const subsys = buf.readUInt16LE(optOff + 68);
    out.subsystem = subsys === 2 ? "GUI" : subsys === 3 ? "Console" : subsys === 1 ? "Native" : `0x${subsys.toString(16)}`;
  }
  const imageBase = is64 && optOff + 0x20 <= buf.length
    ? Number(buf.readBigUInt64LE(optOff + 24))
    : optOff + 32 <= buf.length
      ? buf.readUInt32LE(optOff + 28)
      : 0;
  out.imageBase = "0x" + imageBase.toString(16);

  // 数据目录：导入表 = index 1，导出表 = index 0
  const ddOff = optOff + (is64 ? 112 : 96);
  const readDir = (idx) => {
    const o = ddOff + idx * 8;
    if (o + 8 > buf.length) return { rva: 0, size: 0 };
    return { rva: buf.readUInt32LE(o), size: buf.readUInt32LE(o + 4) };
  };
  const importDir = readDir(1);
  const exportDir = readDir(0);

  // 节表
  const secOff = optOff + optSize;
  const sections = [];
  for (let i = 0; i < numSections; i++) {
    const o = secOff + i * 40;
    if (o + 40 > buf.length) break;
    const name = buf.toString("latin1", o, o + 8).replace(/\0+$/, "");
    const vsize = buf.readUInt32LE(o + 8);
    const vaddr = buf.readUInt32LE(o + 12);
    const rawSize = buf.readUInt32LE(o + 16);
    const rawPtr = buf.readUInt32LE(o + 20);
    const chars = buf.readUInt32LE(o + 36);
    const raw = rawPtr + rawSize <= buf.length && rawSize > 0 ? buf.subarray(rawPtr, rawPtr + rawSize) : Buffer.alloc(0);
    sections.push({
      name, vsize, vaddr: "0x" + vaddr.toString(16), rawSize, rawPtr: "0x" + rawPtr.toString(16),
      flags: [(chars & 0x40000000) ? "R" : "-", (chars & 0x80000000) ? "W" : "-", (chars & 0x20000000) ? "X" : "-"].join(""),
      entropy: entropy(raw),
    });
  }
  out.sections = sections;

  const rvaToOff = (rva) => {
    for (const s of sections) {
      const va = parseInt(s.vaddr, 16);
      if (rva >= va && rva < va + Math.max(s.vsize, s.rawSize)) return Number(s.rawPtr) + (rva - va);
    }
    return -1;
  };

  // 导入表
  if (importDir.rva) {
    let off = rvaToOff(importDir.rva);
    for (let i = 0; off > 0 && off + 20 <= buf.length && i < 512; i++, off += 20) {
      const oft = buf.readUInt32LE(off);
      const nameRva = buf.readUInt32LE(off + 12);
      const ft = buf.readUInt32LE(off + 16);
      if (!nameRva) break;
      const nameOff = rvaToOff(nameRva);
      if (nameOff < 0 || nameOff >= buf.length) break;
      let end = nameOff;
      while (end < buf.length && buf[end] !== 0) end++;
      const dll = buf.toString("latin1", nameOff, end);
      const funcs = [];
      const thunkRva = oft || ft;
      let tOff = rvaToOff(thunkRva);
      const step = is64 ? 8 : 4;
      for (let j = 0; tOff > 0 && tOff + step <= buf.length && j < 2048; j++, tOff += step) {
        const raw64 = is64 ? buf.readBigUInt64LE(tOff) : 0n;
        if (is64 ? raw64 === 0n : buf.readUInt32LE(tOff) === 0) break;
        // 序号导入：最高位为 1，没有名字，跳过
        if (is64 ? (raw64 & 0x8000000000000000n) !== 0n : (buf.readUInt32LE(tOff) & 0x80000000) !== 0) continue;
        const hintRva = is64 ? Number(raw64 & 0x7fffffffn) : buf.readUInt32LE(tOff) & 0x7fffffff;
        const hintOff = rvaToOff(hintRva);
        if (hintOff < 0 || hintOff + 2 >= buf.length) continue;
        let fEnd = hintOff + 2;
        while (fEnd < buf.length && buf[fEnd] !== 0) fEnd++;
        funcs.push(buf.toString("latin1", hintOff + 2, fEnd));
      }
      out.imports.push({ dll, functions: funcs });
    }
  }

  // 导出表
  if (exportDir.rva) {
    const eOff = rvaToOff(exportDir.rva);
    if (eOff > 0 && eOff + 40 <= buf.length) {
      const nNames = buf.readUInt32LE(eOff + 24);
      const namesRva = buf.readUInt32LE(eOff + 32);
      const namesOff = rvaToOff(namesRva);
      const names = [];
      for (let i = 0; i < Math.min(nNames, 4096) && namesOff > 0; i++) {
        const p = namesOff + i * 4;
        if (p + 4 > buf.length) break;
        const nRva = buf.readUInt32LE(p);
        const nOff = rvaToOff(nRva);
        if (nOff < 0) continue;
        let e = nOff;
        while (e < buf.length && buf[e] !== 0) e++;
        names.push(buf.toString("latin1", nOff, e));
      }
      out.exports = names;
    }
  }

  return out;
}

/** 解析 ELF 头（够定位就停）。 */
export function parseELF(buf) {
  const out = { kind: "elf", arch: "", bits: 0, entry: "", endian: "", type: "", sections: [] };
  if (!buf || buf.length < 20) return out;
  out.bits = buf[4] === 2 ? 64 : buf[4] === 1 ? 32 : 0;
  out.endian = buf[5] === 2 ? "big" : "little";
  const le = out.endian === "little";
  const machine = le ? buf.readUInt16LE(18) : buf.readUInt16BE(18);
  out.arch =
    machine === 0x03 ? "x86" :
    machine === 0x3e ? "x64" :
    machine === 0xb7 ? "arm64" :
    machine === 0x28 ? "arm" :
    machine === 0x08 ? "mips" :
    `machine_0x${machine.toString(16)}`;
  const type = le ? buf.readUInt16LE(16) : buf.readUInt16BE(16);
  out.type = type === 2 ? "EXEC" : type === 3 ? "DYN (PIE/so)" : type === 4 ? "CORE" : type === 1 ? "REL" : String(type);
  const eEntry = out.bits === 64
    ? (le ? Number(buf.readBigUInt64LE(24)) : Number(buf.readBigUInt64BE(24)))
    : (le ? buf.readUInt32LE(24) : buf.readUInt32BE(24));
  out.entry = "0x" + eEntry.toString(16);
  return out;
}

/** 扫描加壳特征。 */
export function detectPacker(buf, parsed, strings) {
  const hits = [];
  const secNames = (parsed.sections || []).map((s) => s.name);
  const strHay = (strings || []).join("\n");
  for (const p of PACKERS) {
    const secHit = p.sections.some((s) => secNames.some((n) => n.toLowerCase() === s.toLowerCase()));
    const strHit = p.strings.some((s) => strHay.includes(s));
    if (secHit || strHit) hits.push({ name: p.name, by: secHit ? "section" : "string" });
  }
  const highEntropy = (parsed.sections || []).filter((s) => s.entropy >= 7.2 && s.rawSize > 4096).map((s) => s.name);
  const overall = entropy(buf);
  return {
    hits,
    highEntropySections: highEntropy,
    overallEntropy: overall,
    verdict: hits.length ? hits.map((h) => h.name).join(" / ") : highEntropy.length ? "疑似自定义壳或加密" : "未见明显加壳",
  };
}

/* ───────────────────────── P1 静态初筛 ───────────────────────── */

const STRING_CATEGORIES = [
  { key: "url", re: /^https?:\/\/[^\s"'<>]{4,300}$/i },
  { key: "ip", re: /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d{1,5})?$/ },
  { key: "domain", re: /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|dev|app|xyz|top|cc|me|info|biz|ru|jp|kr|hk|tw|local|lan|internal)$/i },
  { key: "email", re: /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i },
  { key: "windows_path", re: /^[a-z]:\\[^\0"'<>|*?]{3,250}$/i },
  { key: "unix_path", re: /^\/(?:etc|var|usr|opt|home|tmp|root|proc|sys|dev)\/[^\0"'<>]{2,250}$/ },
  { key: "registry", re: /^(?:HKEY_|HKLM|HKCU|SOFTWARE\\|SYSTEM\\)[^\0]{3,250}$/i },
  { key: "guid", re: /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i },
  { key: "base64_blob", re: /^[A-Za-z0-9+/]{80,}={0,2}$/ },
  { key: "hex_blob", re: /^(?:[0-9a-f]{2}){32,}$/i },
  { key: "sql", re: /^SELECT\s|^INSERT\s|^UPDATE\s|^DELETE\s|^CREATE\s+TABLE/i },
  { key: "crypto", re: /\b(AES-?(128|192|256)|RSA|SHA-?(1|256|512)|MD5|HMAC|Base64|PBKDF2|bcrypt|DES|RC4|ChaCha20|XOR|padding|sbox|rijndael)\b/i },
  { key: "flag_like", re: /(?:flag|key|secret|token|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|license|serial|activation|crack|patch)\s*[:=]\s*\S+/i },
  { key: "error_msg", re: /(?:error|failed|exception|denied|invalid|wrong|expired|not found|unauthorized|forbidden)/i },
  { key: "pe_api", re: /^(?:CreateFile|ReadFile|WriteFile|VirtualAlloc|VirtualProtect|LoadLibrary|GetProcAddress|CreateProcess|WinExec|ShellExecute|RegSetValue|RegOpenKey|socket|connect|send|recv|InternetOpen|HttpSend|URLDownload|IsDebuggerPresent|CheckRemoteDebugger|NtQueryInformation|CreateToolhelp|EnumProcess|SetWindowsHookEx|OpenProcess|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|SetThreadContext|MapViewOfFile|CryptEncrypt|CryptDecrypt)[A-Za-z]*$/ },
];

/**
 * 从二进制里提取可读字符串（ASCII + UTF-16LE），并分类。
 * @param {Buffer} buf
 * @param {{ minLen?: number, limit?: number }} [opts]
 */
export function extractStrings(buf, opts = {}) {
  const minLen = Math.max(4, Math.min(Number(opts.minLen) || 6, 32));
  const limit = Math.max(50, Math.min(Number(opts.limit) || 20000, 200000));
  const out = [];

  // ASCII
  let cur = [];
  for (let i = 0; i < buf.length && out.length < limit; i++) {
    const b = buf[i];
    if (b >= 0x20 && b <= 0x7e) {
      cur.push(b);
    } else {
      if (cur.length >= minLen) out.push(Buffer.from(cur).toString("latin1"));
      cur = [];
    }
  }
  if (cur.length >= minLen && out.length < limit) out.push(Buffer.from(cur).toString("latin1"));

  // UTF-16LE：可打印 ASCII 后跟 0x00
  cur = [];
  for (let i = 0; i + 1 < buf.length && out.length < limit; i += 2) {
    const lo = buf[i];
    const hi = buf[i + 1];
    if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
      cur.push(lo);
    } else {
      if (cur.length >= minLen) out.push(Buffer.from(cur).toString("latin1"));
      cur = [];
    }
  }
  if (cur.length >= minLen && out.length < limit) out.push(Buffer.from(cur).toString("latin1"));

  const uniq = [...new Set(out)];
  const buckets = {};
  for (const s of uniq) {
    let hit = false;
    for (const c of STRING_CATEGORIES) {
      if (c.re.test(s)) {
        (buckets[c.key] ||= []).push(s);
        hit = true;
        break;
      }
    }
    if (!hit) (buckets.other ||= []).push(s);
  }
  // 每类截断，避免 thousands 行
  for (const k of Object.keys(buckets)) {
    if (buckets[k].length > 400) buckets[k] = buckets[k].slice(0, 400);
  }
  return { total: uniq.length, buckets };
}

/** 敏感 API 组合 → 行为推断。 */
const BEHAVIOR_RULES = [
  { name: "文件读写", apis: ["CreateFile", "ReadFile", "WriteFile", "MoveFile", "DeleteFile", "CopyFile"] },
  { name: "内存分配/改写", apis: ["VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "HeapAlloc"] },
  { name: "进程注入", apis: ["OpenProcess", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "MapViewOfFile"] },
  { name: "DLL 加载", apis: ["LoadLibrary", "GetProcAddress", "LdrLoadDll", "LoadLibraryEx"] },
  { name: "进程创建", apis: ["CreateProcess", "WinExec", "ShellExecute", "system"] },
  { name: "注册表", apis: ["RegOpenKey", "RegSetValue", "RegCreateKey", "RegDeleteKey"] },
  { name: "网络通信", apis: ["socket", "connect", "send", "recv", "WSAStartup", "InternetOpen", "HttpSendRequest", "URLDownloadToFile", "WinHttpOpen"] },
  { name: "反调试", apis: ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString", "QueryPerformanceCounter", "GetTickCount"] },
  { name: "进程/模块枚举", apis: ["CreateToolhelp32Snapshot", "Process32First", "EnumProcesses", "EnumProcessModules"] },
  { name: "键盘/输入监控", apis: ["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState", "RegisterRawInputDevices"] },
  { name: "屏幕/截图", apis: ["BitBlt", "GetDC", "GetWindowDC", "CreateCompatibleDC"] },
  { name: "加密", apis: ["CryptEncrypt", "CryptDecrypt", "CryptGenKey", "BCryptEncrypt", "BCryptDecrypt"] },
  { name: "服务/持久化", apis: ["CreateService", "OpenSCManager", "StartService", "ChangeServiceConfig"] },
  { name: "权限令牌", apis: ["OpenProcessToken", "LookupPrivilegeValue", "AdjustTokenPrivileges", "DuplicateTokenEx", "ImpersonateLoggedOnUser"] },
];

/**
 * 从导入函数里推断行为。
 * @param {object} parsed parsePE 的结果
 */
export function inferBehavior(parsed) {
  const all = new Set();
  for (const imp of parsed.imports || []) {
    for (const f of imp.functions || []) all.add(f);
  }
  const found = [];
  for (const rule of BEHAVIOR_RULES) {
    const hits = rule.apis.filter((a) => [...all].some((f) => f === a || f.startsWith(a)));
    if (hits.length) found.push({ name: rule.name, apis: hits });
  }
  return found;
}

/* ───────────────────────── P2 可疑点位 ───────────────────────── */

/** 从字符串里捞加密算法实现线索。 */
export function cryptoClues(strings) {
  const hay = strings.join("\n");
  const out = [];
  const table = [
    ["AES", /\b(AES|rijndael|sbox|Te0|Td0|Rcon|SubBytes|ShiftRows|MixColumns)\b/i],
    ["RSA", /\b(RSA|modPow|BigInteger|PKCS#1|OAEP)\b/i],
    ["SHA", /\b(SHA-?1|SHA-?256|SHA-?512|K256|H256)\b/i],
    ["MD5", /\b(MD5|md5_init|md5_update)\b/i],
    ["Base64", /(base64|ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\+)/i],
    ["HMAC", /\b(HMAC|HMAC-SHA)\b/i],
    ["XOR", /\b(xor|XorKey|xor_key)\b/i],
    ["ChaCha20", /\b(chacha20|poly1305)\b/i],
    ["blowfish/3des", /\b(blowfish|3des|des_ede)\b/i],
    ["PBKDF2/bcrypt", /\b(pbkdf2|bcrypt|scrypt|argon2)\b/i],
  ];
  for (const [name, re] of table) {
    if (re.test(hay)) out.push(name);
  }
  // 常见 S-box 常量（AES 第一行）
  if (hay.includes("637c777bf26b6fc5") || hay.includes("0x63,0x7c,0x77,0x7b")) out.push("AES S-box 常量");
  return [...new Set(out)];
}

/** 协议线索：从字符串里找出协议标识、magic、字段名。 */
export function protocolClues(strings) {
  const out = { protocols: [], magics: [], fields: [] };
  const hay = strings.join("\n");
  const protos = [
    ["HTTP", /\b(HTTP\/1\.[01]|Content-Type|Host:|User-Agent:|POST \/|GET \/)\b/],
    ["WebSocket", /\b(websocket|Sec-WebSocket-Key|Upgrade: websocket)\b/i],
    ["gRPC/protobuf", /\b(grpc|protobuf|\.proto|Method: )\b/i],
    ["MQTT", /\b(MQTT|CONNECT|PUBLISH|SUBSCRIBE)\b/],
    ["Redis", /\b(redis|\*[0-9]+\r\n\$[0-9]+\r\n)\b/i],
    ["MySQL", /\b(mysql_native_password|caching_sha2)\b/i],
    ["SMB", /\b(SMB|\\PIPE\\|NTLMSSP)\b/i],
    ["DNS", /\b(DNS|QTYPE|ANSWER SECTION)\b/],
    ["TLS", /\b(TLS|SSLv3|TLS_AES|ClientHello|ServerHello)\b/i],
    ["JSON", /^\s*[\[{][\s\S]*[\]}]\s*$/],
    ["XML/SOAP", /<\?xml|<soap:|<Envelope/i],
    ["custom-magic", /\b([A-Z]{4,8})_?(REQ|RSP|HEADER|MAGIC|SYNC)\b/],
  ];
  for (const [name, re] of protos) if (re.test(hay)) out.protocols.push(name);

  // 4 字节 magic 常量形式
  for (const s of strings) {
    if (/^[A-Z0-9]{4,8}$/.test(s) && /[A-Z]/.test(s)) out.magics.push(s);
  }
  out.magics = [...new Set(out.magics)].slice(0, 40);

  // 字段名：snake_case / camelCase 里像协议字段的
  const fieldRe = /\b([a-z][a-z0-9]*(?:_[a-z0-9]+){1,4})\b/g;
  const set = new Set();
  let m;
  while ((m = fieldRe.exec(hay)) !== null && set.size < 200) {
    const w = m[1];
    if (/^(?:user|pass|token|session|id|type|action|cmd|seq|seq_no|timestamp|sign|sig|nonce|encrypt|decrypt|data|payload|body|header|version|code|msg|err|uid|gid|key|secret)$/.test(w.split("_")[0])) {
      set.add(w);
    }
  }
  out.fields = [...set];
  return out;
}

/* ───────────────────────── P3/P4 脚本模板 ───────────────────────── */

/** Frida hook 模板。 */
export function fridaTemplate({ target = "com.example.app", mode = "java" } = {}) {
  if (mode === "native") {
    return `// native hook —— frida -U -f ${target} -l hook.js --no-pause
// 先确认模块名：frida -U -f ${target} -> Process.enumerateModules()
const MODULE = "libtarget.so";

function hookExport(name) {
  const addr = Module.findExportByName(MODULE, name);
  if (!addr) { console.log("[miss] " + name); return; }
  Interceptor.attach(addr, {
    onEnter(args) {
      this.a = [];
      for (let i = 0; i < 4; i++) this.a.push(args[i]);
      console.log("\\n[+] " + name + " args: " + this.a.map(a => a.toString()).join(" "));
      try { console.log("    arg0 str: " + this.a[0].readUtf8String()); } catch (e) {}
    },
    onLeave(ret) {
      console.log("[-] " + name + " ret: " + ret);
      try { console.log("    ret str: " + ret.readUtf8String()); } catch (e) {}
    },
  });
  console.log("[ok] hooked " + name);
}

setTimeout(() => {
  ["encrypt", "decrypt", "sign", "verify", "checkLicense", "login"].forEach(hookExport);
}, 0);
`;
  }
  return `// java hook —— frida -U -f ${target} -l hook.js --no-pause
Java.perform(function () {
  function hook(cls, method, overloads) {
    try {
      const C = Java.use(cls);
      (overloads || [C[method]]).forEach(function (ov) {
        if (!ov) return;
        ov.implementation = function () {
          const args = Array.prototype.slice.call(arguments);
          console.log("\\n[+] " + cls + "." + method + " <- " + args.map(String).join(" | "));
          const ret = ov.apply(this, arguments);
          console.log("[-] ret: " + ret);
          return ret;
        };
      });
      console.log("[ok] " + cls + "." + method);
    } catch (e) {
      console.log("[miss] " + cls + "." + method + " :: " + e);
    }
  }

  // 先 dump 类名：Java.enumerateLoadedClasses({ onMatch: n => n.indexOf("Crypto") >= 0 && console.log(n) })
  hook("com.example.Crypto", "encrypt");
  hook("com.example.Crypto", "decrypt");
  hook("com.example.License", "check");
});
`;
}

/** x64dbg 断点脚本。 */
export function x64dbgTemplate({ entry = "0x401000" } = {}) {
  return `// x64dbg 脚本：把下面存成 .x64dbg.txt，命令行：x64dbg.exe -s script.txt target.exe
// 或直接贴到 x64dbg 的命令栏
bpx ${entry}
bpx VirtualAllocEx
bpx WriteProcessMemory
bpx CreateRemoteThread
bpx IsDebuggerPresent
bpx CreateFileW
bpx InternetOpenUrlA
log "==== 断点已下 ===="
run
`;
}

/** Ghidra headless 批处理。 */
export function ghidraTemplate({ input = "target.exe", project = "beicai_proj" } = {}) {
  return `#!/bin/bash
# Ghidra headless：批量反编译
# 用法：bash ghidra.sh target.exe
TARGET="\${1:-${input}}"
OUT="\$(basename "\${TARGET}").decompiled.c"

\${GHIDRA_HOME:-/opt/ghidra}/support/analyzeHeadless \\
  /tmp ${project} \\
  -import "\${TARGET}" \\
  -postScript DumpFuncs.java \\
  -scriptPath . \\
  -deleteProject \\
  -log /tmp/ghidra.log

echo "输出：\${OUT}"
`;
}

/** DumpFuncs.java —— 配套上面的脚本。 */
export function ghidraDumpFuncs() {
  return `// DumpFuncs.java —— 放在 ghidra.sh 同目录
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;

public class DumpFuncs extends GhidraScript {
  @Override
  public void run() throws Exception {
    DecompInterface di = new DecompInterface();
    di.openProgram(currentProgram);
    FunctionManager fm = currentProgram.getFunctionManager();
    for (Function f : fm.getFunctions(true)) {
      DecompileResults r = di.decompileFunction(f, 60, monitor);
      if (r != null && r.decompileCompleted()) {
        println("// === " + f.getName() + " @ " + f.getEntryPoint() + " ===");
        println(r.getDecompiledFunction().getC());
      }
    }
    di.dispose();
  }
}
`;
}

/** IDA 批处理脚本。 */
export function idaTemplate({ input = "target.exe" } = {}) {
  return `# IDA 批处理：idat64 -A -Sdump_all.py ${input}
import idautils
import idc

for ea in idautils.Functions():
    print("// === %s @ 0x%x ===" % (idc.get_func_name(ea), ea))
    for head in idautils.Heads(ea, idc.get_func_attr(ea, idc.FUNCATTR_END)):
        print("  0x%x: %s" % (head, idc.generate_disasm_line(head, 0)))
`;
}

/** 脱壳指南（按壳给步骤）。 */
export function unpackGuide(packer) {
  const p = String(packer || "").toLowerCase();
  if (p.includes("upx")) {
    return `# UPX 脱壳
upx -d target.exe -o target.unpacked.exe
# UPX 被改过壳标志时：
#   1) x64dbg 载入，跑到 PUSHAD 后
#   2) 在 ESP 上设硬件断点：hr esp
#   3) F9 跑，落在 POPAD 附近
#   4) 用 Scylla 修复 IAT，dump
#   5) 或直接改壳特征：把 "UPX!" 改成 "UPY!" 再过 upx -d
`;
  }
  if (p.includes("themida") || p.includes("winlicense")) {
    return `# Themida / WinLicense
# 1) 先确认版本：strings target.exe | grep -iE "themida|winlicense|oreans"
# 2) 常见路线：
#    · 找 VM 入口：x64dbg 载入后硬件断点在 VirtualAlloc，记下分配区
#    · 等到 OEP：对 .text 段设内存断点（访问=执行）
#    · IAT 修复：Scylla，自动搜索 + 手动补
#    · 反调试：ScyllaHide 插件（Profile: Themida）先过掉
# 3) 脱出来之后先看节区熵有没有降下来
`;
  }
  if (p.includes("vmp") || p.includes("vmprotect")) {
    return `# VMProtect
# 1) 识别版本：strings | grep -i "VMProtect"
# 2) 处理路线：
#    · 先过反调试：ScyllaHide
#    · 找 OEP：在 VirtualProtect 上断点，看哪段被改成 EXECUTE_READ
#    · dump：Scylla + 手动修 IAT
#    · 被虚拟化的函数没法直接还原，只能动态 hook 抓输入输出
# 3) 虚拟化函数的最优解是动态：frida 或 x64dbg 在调用点记参数
`;
  }
  if (p.includes(".net") || p.includes("electron") || p.includes("pyinstaller") || p.includes("go") || p.includes("rust")) {
    return `# 非加壳，是打包器
# .NET      → dnSpy / ILSpy 直接反编译
# Electron  → npx asar extract app.asar out/
# PyInstaller → pyinstxtractor.py target.exe，再 uncompyle6 反 pyc
# Go        → GoReSym / IDA + go_parser
# Rust      → 有符号就没问题，去符号靠字符串和 panic 信息定位
`;
  }
  return `# 通用脱壳流程
# 1) 查壳：DIE (Detect It Easy) / PEiD
# 2) 找 OEP：
#    · x64dbg 载入，ESP 定律：PUSHAD 后 hr esp，F9
#    · 或对代码段设内存访问断点
# 3) dump：Scylla / LordPE / PE dump
# 4) 修 IAT：Scylla 自动搜索，失败就手动补
# 5) 校验：dump 出来的文件用 DIE 再看一次，节区熵应该降下来
`;
}

/* ───────────────────────── 主入口：一条命令跑完 P0–P2 ───────────────────────── */

/**
 * 静态分析一个文件，返回 P0–P2 全部产出。
 * @param {string} filePath
 * @returns {object}
 */
export function analyzeFile(filePath) {
  const st = statSync(filePath);
  const buf = readFileSync(filePath);
  const sha256 = createHash("sha256").update(buf).digest("hex");
  const md5 = createHash("md5").update(buf).digest("hex");
  const sniff = sniffType(buf);

  let parsed = {};
  if (sniff.plat === "pe") parsed = parsePE(buf);
  else if (sniff.plat === "elf") parsed = parseELF(buf);
  else parsed = { kind: sniff.plat, arch: "", bits: 0, sections: [] };

  const stringsResult = extractStrings(buf, { minLen: 6, limit: 30000 });
  const flat = Object.values(stringsResult.buckets).flat();
  const packer = detectPacker(buf, parsed, flat);
  const behavior = sniff.plat === "pe" ? inferBehavior(parsed) : [];
  const crypto = cryptoClues(flat);
  const protocol = protocolClues(flat);

  return {
    file: { path: filePath, name: basename(filePath), ext: extname(filePath), size: st.size, mtime: st.mtime.toISOString() },
    hashes: { sha256, md5 },
    sniff,
    parsed,
    packer,
    behavior,
    crypto,
    protocol,
    strings: stringsResult.buckets,
    stringTotal: stringsResult.total,
    unpackGuide: unpackGuide(packer.verdict),
  };
}

/** P5 报告卡。 */
export function analysisCard(a) {
  const p = a.parsed || {};
  const lines = [
    "## 目标分析卡",
    `- 名称：${a.file.name}（${a.file.size} 字节）`,
    `- 文件类型：${a.sniff.name}`,
    `- 架构：${p.arch || "?"} / ${p.bits ? p.bits + " 位" : "?"}${p.subsystem ? " / " + p.subsystem : ""}`,
    `- 入口：${p.entry || "?"}${p.imageBase ? " 基址 " + p.imageBase : ""}`,
    `- 加壳：${a.packer.verdict}`,
    `- 整体熵：${a.packer.overallEntropy}`,
    `- SHA256：${a.hashes.sha256}`,
    "",
    "## 节区",
    ...(p.sections || []).map((s) => `- ${s.name.padEnd(10)} ${s.flags} 熵 ${s.entropy} 大小 ${s.rawSize}`),
    "",
    "## 导入",
    ...((p.imports || []).slice(0, 40).map((i) => `- ${i.dll}: ${i.functions.slice(0, 12).join(", ")}${i.functions.length > 12 ? " …" : ""}`)),
    "",
    "## 行为推断",
    ...(a.behavior.length ? a.behavior.map((b) => `- ${b.name}: ${b.apis.join(", ")}`) : ["- 无（可能静态链接或加了壳）"]),
    "",
    "## 加密线索",
    `- ${a.crypto.length ? a.crypto.join(", ") : "未命中"}`,
    "",
    "## 协议线索",
    `- 协议：${a.protocol.protocols.length ? a.protocol.protocols.join(", ") : "未命中"}`,
    `- Magic：${a.protocol.magics.slice(0, 12).join(", ") || "无"}`,
    `- 字段：${a.protocol.fields.slice(0, 20).join(", ") || "无"}`,
    "",
    "## 关键字符串",
  ];
  for (const [k, v] of Object.entries(a.strings)) {
    if (k === "other" || !v.length) continue;
    lines.push(`- ${k}（${v.length}）: ${v.slice(0, 5).join(" | ")}`);
  }
  return lines.join("\n");
}

/** 从目录里挑可执行文件。 */
export function listCandidates(dir) {
  const exts = new Set([".exe", ".dll", ".sys", ".so", ".dylib", ".bin", ".apk", ".dex", ".jar", ".node", ".efi", ".ocx", ".cpl"]);
  const out = [];
  const walk = (d, depth = 0) => {
    if (depth > 3 || out.length > 500) return;
    let items;
    try {
      items = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const it of items) {
      const fp = join(d, it.name);
      if (it.isDirectory()) walk(fp, depth + 1);
      else if (exts.has(extname(it.name).toLowerCase())) out.push(fp);
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
}
