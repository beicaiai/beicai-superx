// 贝才控制台 · 侦察扫描器
//
// 纯 Node 实现，不依赖 nmap / masscan / gobuster。三件事：
//   tcpScan      TCP connect 扫描（Node 没有 raw socket，connect 扫描够用且不需要管理员）
//   httpProbe    存活探测 + 标题 + 指纹 + 头信息
//   dnsEnum      A/AAAA/CNAME/MX/TXT/NS 解析 + 子域爆破
//   dirBrute     目录/接口爆破
//
// 全部带并发闸门和超时，单机跑几百个目标不会把宿主拖死。

import net from "node:net";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { URL } from "node:url";

/** 常用端口 → 服务名。扫描结果直接给出人类能读的名字。 */
export const PORT_MAP = {
  21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 69: "tftp",
  80: "http", 81: "http-alt", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc",
  137: "netbios-ns", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap",
  443: "https", 445: "smb", 465: "smtps", 500: "isakmp", 513: "rlogin", 514: "rsh",
  587: "submission", 636: "ldaps", 873: "rsync", 902: "vmware", 993: "imaps",
  995: "pop3s", 1025: "nfs-or-iis", 1080: "socks", 1099: "rmi", 1433: "mssql",
  1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2181: "zookeeper",
  2222: "ssh-alt", 2375: "docker", 2376: "docker-tls", 3000: "node-dev", 3306: "mysql",
  3389: "rdp", 4444: "metasploit", 4848: "glassfish", 5000: "flask", 5432: "postgres",
  5672: "rabbitmq", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "k8s-api",
  7001: "weblogic", 7002: "weblogic-ssl", 8000: "http-alt", 8009: "ajp13",
  8080: "http-proxy", 8081: "http-alt", 8088: "http-alt", 8161: "activemq",
  8443: "https-alt", 8888: "http-alt", 9000: "php-fpm", 9001: "supervisor",
  9042: "cassandra", 9090: "http-alt", 9092: "kafka", 9200: "elasticsearch",
  9300: "elasticsearch-tcp", 9418: "git", 9443: "https-alt", 10000: "webmin",
  11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb", 27018: "mongodb",
  50000: "jenkins", 50070: "hdfs", 61616: "activemq-openwire",
};

/** 内网 / 域环境高频端口。 */
export const TOP_PORTS_LOCAL = [
  21, 22, 23, 80, 135, 139, 443, 445, 1433, 1521, 3306, 3389,
  5432, 5900, 6379, 7001, 8000, 8009, 8080, 8081, 8443, 9000, 9200, 11211, 27017,
];

/** 外网打点高频端口。 */
export const TOP_PORTS_WEB = [
  80, 443, 8080, 8443, 8000, 8888, 9000, 9090, 7001, 8081, 8088, 3000, 5000,
  22, 21, 3306, 6379, 9200, 11211, 27017,
];

/** 并发信号量。跑满就排队，不无限开 socket。 */
function semaphore(limit) {
  let active = 0;
  const queue = [];
  const next = () => {
    if (active >= limit || queue.length === 0) return;
    active += 1;
    const { fn, resolve, reject } = queue.shift();
    Promise.resolve()
      .then(fn)
      .then(resolve, reject)
      .finally(() => {
        active -= 1;
        next();
      });
  };
  return (fn) =>
    new Promise((resolve, reject) => {
      queue.push({ fn, resolve, reject });
      next();
    });
}

/** 单端口 connect 探测。返回 open / closed / filtered（超时）。 */
export function probePort(host, port, timeoutMs = 1200) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = new net.Socket();
    let done = false;
    const finish = (state, banner = "") => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch { /* ignore */ }
      resolve({ port, state, ms: Date.now() - started, banner: banner.slice(0, 400) });
    };
    sock.setTimeout(timeoutMs);
    sock.once("connect", () => {
      // 连上立刻读一下 banner（SSH/FTP/SMTP 会主动发）
      sock.once("data", (buf) => finish("open", buf.toString("latin1")));
      setTimeout(() => finish("open"), 300);
    });
    sock.once("timeout", () => finish("filtered"));
    sock.once("error", (err) => {
      const code = err && err.code;
      if (code === "ECONNREFUSED") finish("closed");
      else if (code === "ETIMEDOUT") finish("filtered");
      else if (code === "EHOSTUNREACH" || code === "ENETUNREACH") finish("unreachable");
      else finish("filtered");
    });
    try {
      sock.connect(port, host);
    } catch {
      finish("filtered");
    }
  });
}

/**
 * TCP connect 扫描。
 * @param {string} host
 * @param {number[]} ports
 * @param {{ concurrency?: number, timeoutMs?: number, onProgress?: (done:number,total:number)=>void }} [opts]
 * @returns {Promise<{host:string, open:object[], closed:number, filtered:number, elapsedMs:number}>}
 */
export async function tcpScan(host, ports, opts = {}) {
  const started = Date.now();
  const limit = semaphore(Math.max(1, Math.min(Number(opts.concurrency) || 128, 512)));
  const timeoutMs = Math.max(200, Math.min(Number(opts.timeoutMs) || 1200, 10000));
  const list = [...new Set((ports || []).map(Number).filter((p) => p > 0 && p < 65536))];
  const results = [];
  let doneCount = 0;

  await Promise.all(
    list.map((port) =>
      limit(async () => {
        const r = await probePort(host, port, timeoutMs);
        results.push(r);
        doneCount += 1;
        if (typeof opts.onProgress === "function" && doneCount % 25 === 0) {
          try { opts.onProgress(doneCount, list.length); } catch { /* 回调炸了不影响扫描 */ }
        }
      }),
    ),
  );

  const open = results
    .filter((r) => r.state === "open")
    .sort((a, b) => a.port - b.port)
    .map((r) => ({ port: r.port, service: PORT_MAP[r.port] || "", banner: r.banner, ms: r.ms }));

  return {
    host,
    open,
    closed: results.filter((r) => r.state === "closed").length,
    filtered: results.filter((r) => r.state === "filtered" || r.state === "unreachable").length,
    elapsedMs: Date.now() - started,
  };
}

/** 从 HTML 里抠 <title>。 */
export function extractTitle(html) {
  const m = /<title[^>]*>([\s\S]{0,300}?)<\/title>/i.exec(String(html || ""));
  return m ? m[1].replace(/\s+/g, " ").trim() : "";
}

/** 指纹规则：命中就往 tech 里塞。手写够用，不引库。 */
const FINGERPRINTS = [
  [/wp-content|wp-includes/i, "WordPress"],
  [/\/sites\/default\/files|Drupal\.settings/i, "Drupal"],
  [/Joomla!/i, "Joomla"],
  [/thinkphp/i, "ThinkPHP"],
  [/laravel_session/i, "Laravel"],
  [/__NEXT_DATA__|_next\/static/i, "Next.js"],
  [/__NUXT__|\/_nuxt\//i, "Nuxt"],
  [/ng-version=|angular\.min\.js/i, "Angular"],
  [/react-dom|__REACT_DEVTOOLS/i, "React"],
  [/vue\.js|data-v-[0-9a-f]{8}/i, "Vue"],
  [/csrfmiddlewaretoken/i, "Django"],
  [/JSESSIONID/i, "Java (Servlet)"],
  [/PHPSESSID/i, "PHP"],
  [/ASP\.NET_SessionId|__VIEWSTATE/i, "ASP.NET"],
  [/Server: nginx/i, "nginx"],
  [/Server: Apache/i, "Apache"],
  [/Server: Microsoft-IIS/i, "IIS"],
  [/Server: openresty/i, "OpenResty"],
  [/Server: Caddy/i, "Caddy"],
  [/X-Powered-By: Express/i, "Express"],
  [/X-Powered-By: PHP/i, "PHP"],
  [/X-Powered-By: ASP\.NET/i, "ASP.NET"],
  [/swagger-ui|openapi\.json|api-docs/i, "Swagger/OpenAPI"],
  [/actuator|spring-boot/i, "Spring Boot"],
  [/grafana/i, "Grafana"],
  [/jenkins/i, "Jenkins"],
  [/elasticsearch|you know, for search/i, "Elasticsearch"],
  [/kibana/i, "Kibana"],
  [/rabbitmq/i, "RabbitMQ"],
  [/kafka/i, "Kafka"],
  [/minio/i, "MinIO"],
  [/<meta name="generator" content="Hugo/i, "Hugo"],
  [/cloudflare|cf-ray/i, "Cloudflare"],
  [/sucuri|incapsula|akamai/i, "WAF/CDN"],
];

/** 头部 + 正文一起喂进指纹库。 */
export function detectTech(headers = {}, body = "") {
  const hay = Object.entries(headers)
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`)
    .join("\n") + "\n" + String(body).slice(0, 20000);
  const hits = new Set();
  for (const [re, name] of FINGERPRINTS) {
    if (re.test(hay)) hits.add(name);
  }
  return [...hits];
}

/** 裸 HTTP(S) 请求，绕过 fetch 的重定向/UA 限制，能拿原始头。 */
function rawRequest(urlString, { timeoutMs = 8000, method = "GET", headers = {}, body = null, follow = 0 } = {}) {
  return new Promise((resolve) => {
    let u;
    try {
      u = new URL(urlString);
    } catch (e) {
      resolve({ ok: false, error: `URL 解析失败：${e.message}` });
      return;
    }
    const mod = u.protocol === "https:" ? https : http;
    const req = mod.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search,
        method,
        rejectUnauthorized: false,
        timeout: timeoutMs,
        headers: {
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0 Safari/537.36",
          Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
          "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on("data", (c) => {
          size += c.length;
          if (size > 2 * 1024 * 1024) return;
          chunks.push(c);
        });
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString("utf8");
          const location = res.headers.location;
          if (follow > 0 && location && res.statusCode >= 300 && res.statusCode < 400) {
            const nextUrl = new URL(location, urlString).toString();
            rawRequest(nextUrl, { timeoutMs, method: "GET", headers, follow: follow - 1 })
              .then(resolve)
              .catch(() => resolve({ ok: true, url: urlString, status: res.statusCode, headers: res.headers, body: text, bytes: buf.length }));
            return;
          }
          resolve({
            ok: true,
            url: urlString,
            status: res.statusCode,
            headers: res.headers,
            body: text,
            bytes: buf.length,
            bodyTruncated: size > 2 * 1024 * 1024,
          });
        });
      },
    );
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, error: `请求超时 ${timeoutMs}ms` });
    });
    req.on("error", (e) => resolve({ ok: false, error: e.message }));
    if (body) req.write(body);
    req.end();
  });
}

/**
 * HTTP 存活探测：协议自选（https 不通就退 http）、拿标题、指纹、关键头。
 * @param {string} target 域名或 URL
 * @param {{ timeoutMs?: number, path?: string }} [opts]
 */
export async function httpProbe(target, opts = {}) {
  const timeoutMs = Math.min(Math.max(Number(opts.timeoutMs) || 8000, 1000), 30000);
  const base = /^https?:\/\//i.test(target) ? target : `https://${target}`;
  const path = opts.path || "/";
  let url = new URL(path, base).toString();
  let r = await rawRequest(url, { timeoutMs, follow: 2 });

  // https 握手失败 → 退 http 再试一次
  if (!r.ok && /^https:/i.test(url)) {
    url = url.replace(/^https:/i, "http:");
    r = await rawRequest(url, { timeoutMs, follow: 2 });
  }
  if (!r.ok) {
    const single = await rawRequest(url, { timeoutMs, follow: 0 });
    if (!single.ok) return { ok: false, url, error: single.error };
    r = single;
  }

  const title = extractTitle(r.body);
  const tech = detectTech(r.headers, r.body);
  const interesting = {};
  for (const k of ["server", "x-powered-by", "set-cookie", "location", "x-frame-options",
    "content-security-policy", "strict-transport-security", "access-control-allow-origin",
    "x-aspnet-version", "x-generator", "via", "cf-ray"]) {
    if (r.headers[k] !== undefined) interesting[k] = r.headers[k];
  }

  return {
    ok: true,
    url: r.url,
    status: r.status,
    title,
    tech,
    headers: interesting,
    bytes: r.bytes,
  };
}

/**
 * DNS 枚举：A / AAAA / CNAME / MX / TXT / NS。
 * @param {string} domain
 */
export async function dnsEnum(domain) {
  const out = { domain, a: [], aaaa: [], cname: [], mx: [], txt: [], ns: [] };
  const guard = async (fn, key) => {
    try {
      const v = await fn();
      out[key] = v;
    } catch { /* 记录类型不存在很正常，跳过 */ }
  };
  await Promise.all([
    guard(async () => (await dns.resolve4(domain)), "a"),
    guard(async () => (await dns.resolve6(domain)), "aaaa"),
    guard(async () => (await dns.resolveCname(domain)), "cname"),
    guard(async () => (await dns.resolveMx(domain)).map((m) => `${m.priority} ${m.exchange}`), "mx"),
    guard(async () => (await dns.resolveTxt(domain)).map((t) => t.join("")), "txt"),
    guard(async () => (await dns.resolveNs(domain)), "ns"),
  ]);
  return out;
}

/** 内置子域字典。够用，不多。 */
export const SUB_WORDLIST = [
  "www", "mail", "smtp", "pop", "imap", "webmail", "mx", "mx1", "mx2",
  "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
  "api", "api1", "api2", "open", "openapi", "gateway", "gw", "proxy",
  "admin", "manage", "manager", "console", "portal", "dashboard", "panel",
  "test", "dev", "staging", "stage", "uat", "pre", "preview", "demo", "beta", "sandbox",
  "app", "mobile", "m", "wap", "h5", "static", "assets", "cdn", "img", "image", "file", "files",
  "download", "up", "upload", "docs", "doc", "wiki", "help", "support", "kf",
  "vpn", "remote", "rdp", "ssh", "ftp", "sftp", "git", "gitlab", "github", "svn", "jenkins",
  "ci", "cd", "build", "deploy", "jenkins", "hudson",
  "db", "database", "mysql", "redis", "mongo", "es", "elastic", "kibana", "grafana",
  "monitor", "monitoring", "status", "health", "metrics", "log", "logs", "elk",
  "oa", "erp", "crm", "hr", "finance", "cms", "blog", "shop", "mall", "pay", "payment",
  "sso", "auth", "login", "id", "account", "user", "uc", "cas",
  "intranet", "internal", "office", "mail2", "web", "web1", "web2", "www1", "www2",
  "old", "new", "backup", "bak", "archive", "v2", "v3", "v1",
];

/**
 * 子域爆破。并发受控，超时短。
 * @param {string} domain
 * @param {{ wordlist?: string[], concurrency?: number, timeoutMs?: number }} [opts]
 * @returns {Promise<{domain:string, hits:object[], tried:number}>}
 */
export async function subdomainBrute(domain, opts = {}) {
  const words = (opts.wordlist && opts.wordlist.length ? opts.wordlist : SUB_WORDLIST)
    .map((w) => String(w).trim().toLowerCase())
    .filter(Boolean);
  const limit = semaphore(Math.max(1, Math.min(Number(opts.concurrency) || 40, 200)));
  const timeoutMs = Math.max(500, Math.min(Number(opts.timeoutMs) || 2500, 10000));
  const hits = [];

  const resolveOnce = (host) =>
    new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), timeoutMs);
      dns.lookup(host, { all: true })
        .then((addrs) => {
          clearTimeout(timer);
          if (!addrs || !addrs.length) return resolve(null);
          resolve(addrs.map((a) => a.address));
        })
        .catch(() => {
          clearTimeout(timer);
          resolve(null);
        });
    });

  await Promise.all(
    words.map((w) =>
      limit(async () => {
        const host = `${w}.${domain}`;
        const ips = await resolveOnce(host);
        if (ips && ips.length) hits.push({ host, ips });
      }),
    ),
  );

  hits.sort((a, b) => a.host.localeCompare(b.host));
  return { domain, hits, tried: words.length };
}

/** 目录 / 接口爆破默认字典。 */
export const DIR_WORDLIST = [
  "admin", "login", "logout", "register", "signup", "signin", "dashboard", "console",
  "api", "api/v1", "api/v2", "api/v3", "api/admin", "api/user", "api/login", "api/config",
  "actuator", "actuator/env", "actuator/health", "actuator/heapdump", "actuator/mappings",
  "swagger-ui.html", "swagger-ui", "swagger.json", "openapi.json", "api-docs", "v2/api-docs",
  "graphql", "graphiql", "playground",
  ".git/config", ".git/HEAD", ".svn/entries", ".env", ".env.local", ".env.production",
  "config.json", "config.php", "config.yaml", "config.yml", "settings.py", "web.config",
  "robots.txt", "sitemap.xml", "crossdomain.xml", "security.txt",
  "backup.zip", "backup.sql", "www.zip", "web.zip", "site.zip", "db.sql", "dump.sql",
  "phpinfo.php", "info.php", "test.php", "shell.php",
  "phpmyadmin", "pma", "adminer.php", "mysql", "redis",
  "upload", "uploads", "files", "file", "download", "static", "assets", "public",
  "debug", "dev", "test", "staging", "status", "health", "metrics", "monitor",
  "jenkins", "hudson", "console", "script", "manager", "jmx-console",
  "druid/index.html", "druid/login.html", "solr", "elasticsearch", "kibana",
  "wp-admin", "wp-login.php", "wp-json", "administrator", "user/login",
  "cgi-bin/", "server-status", "server-info", "trace", "console/",
  "WEB-INF/web.xml", "META-INF/", "classes/",
];

/**
 * 目录爆破。只看状态码和长度变化。
 * @param {string} baseUrl
 * @param {{ wordlist?: string[], concurrency?: number, timeoutMs?: number, codes?: number[] }} [opts]
 */
export async function dirBrute(baseUrl, opts = {}) {
  const words = (opts.wordlist && opts.wordlist.length ? opts.wordlist : DIR_WORDLIST)
    .map((w) => String(w).replace(/^\/+/, ""))
    .filter(Boolean);
  const want = new Set(opts.codes && opts.codes.length ? opts.codes : [200, 201, 204, 301, 302, 307, 401, 403, 405, 500]);
  const limit = semaphore(Math.max(1, Math.min(Number(opts.concurrency) || 24, 100)));
  const timeoutMs = Math.max(1000, Math.min(Number(opts.timeoutMs) || 6000, 20000));
  const hits = [];
  const base = baseUrl.replace(/\/+$/, "");

  await Promise.all(
    words.map((w) =>
      limit(async () => {
        const url = `${base}/${w}`;
        const r = await rawRequest(url, { timeoutMs, follow: 0 });
        if (!r.ok) return;
        if (!want.has(r.status)) return;
        hits.push({ url, status: r.status, size: r.bytes, title: extractTitle(r.body) });
      }),
    ),
  );

  hits.sort((a, b) => a.url.localeCompare(b.url));
  return { baseUrl, hits, tried: words.length };
}

/** 判断一个字符串是不是 IP / 网段。 */
export function classifyTarget(input) {
  const s = String(input || "").trim();
  if (!s) return { kind: "empty" };
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s)) return { kind: s.includes("/") ? "cidr" : "ip" };
  if (/^[0-9a-f:]+$/i.test(s) && s.includes(":")) return { kind: "ip" };
  if (/^https?:\/\//i.test(s)) return { kind: "url" };
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(s)) return { kind: "domain" };
  return { kind: "unknown" };
}

/** 展开 CIDR：只展开 /24 及以上，防止一把扫 65536 个 IP。 */
export function expandCidr(cidr, maxHosts = 256) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(String(cidr || "").trim());
  if (!m) return [];
  const base = (Number(m[1]) << 24) | (Number(m[2]) << 16) | (Number(m[3]) << 8) | Number(m[4]);
  const bits = Number(m[5]);
  if (bits < 8 || bits > 32) return [];
  const size = 2 ** (32 - bits);
  if (size > maxHosts) return [];
  const out = [];
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const net = (base & mask) >>> 0;
  const first = bits >= 31 ? net : net + 1;
  const last = bits >= 31 ? net + size - 1 : net + size - 2;
  for (let i = first; i <= last; i++) {
    out.push([(i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255].join("."));
  }
  return out;
}

export { rawRequest };
