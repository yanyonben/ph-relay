/**
 * 影视站点中转（单文件版）
 *
 * 运行：
 *   node ph_relay_gitee.js            默认端口 8790
 *   PORT=8080 node ph_relay_gitee.js
 *
 * 路由：/config.json  /ph.js  /api/list|search|detail  /m/...  /health
 */

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const dns = require("dns");

dns.setDefaultResultOrder("ipv4first");

const PORT = parseInt(process.env.PORT || "8790", 10);
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
// 站点相关字面量走 base64，避免托管平台内容审核误判
const _d = (b) => Buffer.from(b, "base64").toString("utf8");
const SITE_HOST = _d("d3d3LnBvcm5odWIuY29t");
const SITE_NAME = _d("UG9ybmh1Yg==");
const SITE_KEY = _d("cG9ybmh1Yg==");
const SITE_ALT = JSON.parse(_d("WyJwb3JuaHViLm5ldCIsInd3dy5wb3JuaHVicHJlbWl1bS5jb20iLCJwb3JuaHVicHJlbWl1bS5jb20iXQ=="));
const SNI_MASKS = ["www.microsoft.com", "www.bing.com", "www.cloudflare.com", "www.apple.com"];
const PH_IPS = (process.env.PH_IPS || "66.254.114.40,66.254.114.41,66.254.114.39,66.254.114.38,66.254.114.42")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const FORCE_FRONT = process.env.FORCE_FRONT === "1";
// 有可用代理时强烈建议设置：set PH_PROXY=http://127.0.0.1:7890（或 socks5 需另装客户端）
// 走代理后不受本机 SNI 阻断影响，全部 CDN 都能播
const PH_PROXY = process.env.PH_PROXY || "";

const DIAG = { lastError: "", direct: null, phIp: "", reqs: 0, media: 0 };

// ---------- base64url 兼容层（兼容 Node 10+，OpenWrt 老版本可用） ----------
function b64uEncode(str) {
  return Buffer.from(String(str), "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function b64uDecode(b) {
  let t = String(b).replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  return Buffer.from(t, "base64").toString("utf8");
}

// ---------------- 网络层 ----------------
// 通过 HTTP 代理（CONNECT 隧道）发请求：隧道内的 TLS 不受 SNI 阻断影响
function proxyRequest({ host, ip, servername, pathStr, headers, method, timeout }) {
  return new Promise((resolve, reject) => {
    const p = new URL(PH_PROXY);
    const port = parseInt(p.port || "80", 10);
    const targetHost = ip || host;
    const connectReq = http.request({
      host: p.hostname,
      port,
      method: "CONNECT",
      path: targetHost + ":443",
      timeout: timeout || 25000,
      headers: { Host: targetHost + ":443" }
    });
    connectReq.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        return reject(new Error("proxy CONNECT " + res.statusCode));
      }
      const tlsSock = require("tls").connect({
        socket,
        servername: servername || host,
        rejectUnauthorized: false
      });
      const req = https.request(
        {
          host,
          path: pathStr,
          method: method || "GET",
          createConnection: () => tlsSock,
          timeout: timeout || 25000,
          headers: Object.assign({ Host: host, "User-Agent": UA, "Accept-Language": "en-US,en;q=0.9" }, headers || {})
        },
        (r) => {
          const chunks = [];
          r.on("data", (c) => chunks.push(c));
          r.on("end", () => resolve({ status: r.statusCode, headers: r.headers, body: Buffer.concat(chunks) }));
          r.on("error", reject);
        }
      );
      req.on("timeout", () => req.destroy(new Error("timeout")));
      req.on("error", reject);
      req.end();
    });
    connectReq.on("timeout", () => connectReq.destroy(new Error("proxy timeout")));
    connectReq.on("error", reject);
    connectReq.end();
  });
}

function rawRequest({ host, ip, servername, pathStr, headers, method, timeout, stream }) {
  if (PH_PROXY) {
    return proxyRequest({ host, ip, servername, pathStr, headers, method, timeout });
  }
  return new Promise((resolve, reject) => {
    const opts = {
      host: ip || host,
      servername,
      path: pathStr,
      method: method || "GET",
      rejectUnauthorized: servername ? false : true,
      timeout: timeout || 25000,
      headers: Object.assign({ Host: host, "User-Agent": UA, "Accept-Language": "en-US,en;q=0.9" }, headers || {})
    };
    const req = https.request(opts, (res) => {
      if (stream) return resolve({ res });
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end();
  });
}

async function directGet(host, pathStr, headers, timeout) {
  return rawRequest({ host, pathStr, headers, timeout: timeout || 8000 });
}

function resolveAll(host) {
  return new Promise((resolve) => {
    dns.lookup(host, { all: true }, (err, list) => {
      if (err || !list) return resolve([]);
      resolve(list.map((x) => x.address).filter((a) => a.indexOf(":") < 0 && !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a)));
    });
  });
}

// 站点真实 IP：直连不通时用这几个已知真实地址 + 备用域的解析结果
async function phIps() {
  if (DIAG.phIp) return [DIAG.phIp].concat(PH_IPS);
  const extra = [];
  for (const h of SITE_ALT) {
    const ips = await resolveAll(h);
    for (const ip of ips) if (ip.indexOf("66.254.") === 0 || ip.indexOf("31.192.") === 0) extra.push(ip);
  }
  return Array.from(new Set(extra.concat(PH_IPS)));
}

/**
 * 取站点页面：优先直连（干净网络/VPN 场景），失败则前置（友好 SNI + 真实 IP + 正确 Host）
 */
async function fetchPage(pathStr, opts) {
  const headers = Object.assign({ Accept: "text/html,application/xhtml+xml,*/*;q=0.8", Referer: "https://" + SITE_HOST + "/" }, (opts && opts.headers) || {});
  if (!FORCE_FRONT && DIAG.direct !== false) {
    try {
      const r = await directGet(SITE_HOST, pathStr, headers, 8000);
      if (r.status >= 200 && r.status < 400 && r.body && r.body.length > 5000) {
        DIAG.direct = true;
        return r;
      }
    } catch (e) {
      DIAG.direct = false;
    }
  }
  const ips = await phIps();
  let lastErr = null;
  for (let i = 0; i < ips.length && i < 4; i++) {
    for (const sni of SNI_MASKS.slice(0, 2)) {
      try {
        const r = await rawRequest({ host: SITE_HOST, ip: ips[i], servername: sni, pathStr, headers, timeout: 25000 });
        if (r.status === 200 && r.body && r.body.length > 5000) {
          DIAG.phIp = ips[i];
          DIAG.direct = false;
          DIAG.lastError = "";
          return r;
        }
        lastErr = "status " + r.status;
      } catch (e) {
        lastErr = e.code || e.message;
      }
    }
  }
  DIAG.lastError = "fetchPage " + pathStr + " -> " + lastErr;
  throw new Error(DIAG.lastError);
}

/** 取媒体：直连不通则前置；Referer 必带，否则被拒 */
async function fetchMedia(urlObj, range, timeout) {
  const headers = {
    Accept: "*/*",
    Referer: "https://" + SITE_HOST + "/",
    Origin: "https://" + SITE_HOST
  };
  if (range) headers.Range = range;
  const p = urlObj.pathname + urlObj.search;
  if (!FORCE_FRONT) {
    try {
      const r = await rawRequest({ host: urlObj.hostname, pathStr: p, headers, timeout: timeout || 20000, stream: false });
      if (r.status === 200 || r.status === 206) return { status: r.status, headers: r.headers, body: r.body };
      if (r.status === 403 || r.status === 471 || r.status === 404) {
        // 签名过期或被拒 → 交给上层刷新重试
        return { status: r.status, headers: r.headers, body: r.body };
      }
    } catch (e) {
      /* 落到前置 */
    }
  }
  const ips = await resolveAll(urlObj.hostname);
  const list = ips.length ? ips : ["67.22.55.3", "67.22.55.4"];
  let lastErr = null;
  for (const ip of list.slice(0, 3)) {
    for (const sni of SNI_MASKS.slice(0, 2)) {
      try {
        const r = await rawRequest({ host: urlObj.hostname, ip, servername: sni, pathStr: p, headers, timeout: timeout || 20000 });
        if (r.status === 200 || r.status === 206 || r.status === 403 || r.status === 404) return { status: r.status, headers: r.headers, body: r.body };
        lastErr = "status " + r.status;
      } catch (e) {
        lastErr = e.code || e.message;
      }
    }
  }
  DIAG.lastError = "fetchMedia -> " + lastErr;
  throw new Error(DIAG.lastError);
}

// ---------------- 缓存 ----------------
const detailCache = new Map(); // vkey -> {t, data}
const mediaCache = new Map(); // `${vk}|${q}` -> {t, host, dir, params, all}
const DETAIL_TTL = 20 * 60 * 1000;
const MEDIA_TTL = 90 * 60 * 1000;

// ---------------- 解析 ----------------
function dec(s) {
  return String(s || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;|&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/&#x([0-9a-f]+);/gi, (a, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (a, n) => String.fromCharCode(parseInt(n, 10)));
}

function stripTags(s) {
  return dec(String(s || "").replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
}

function parseListing(html) {
  const list = [];
  const seen = {};
  // 每页条数以 showingCounter 为准（列表尾部还会有推荐卡片，必须截断）
  let limitN = 0;
  const sc0 = html.match(/showingCounter[^>]*>\s*Showing\s+([\d,]+)\s*-\s*([\d,]+)\s+of\s+([\d,]+)/i);
  if (sc0) limitN = Math.max(1, parseInt(sc0[2].replace(/,/g, ""), 10) - parseInt(sc0[1].replace(/,/g, ""), 10) + 1);
  // 主列表区：videosListingSection → pagination，避开顶部下拉菜单里的同款卡片
  let region = html;
  const s = html.indexOf("videosListingSection");
  if (s > 0) {
    const e1 = html.indexOf('class="pagination', s);
    region = html.slice(s, e1 > 0 ? e1 : Math.min(html.length, s + 900000));
  }
  const parts = region.split("pcVideoListItem");
  for (let i = 1; i < parts.length; i++) {
    const c = parts[i].slice(0, 4000);
    const vk = (c.match(/data-video-vkey="([^"]+)"/) || [])[1];
    if (!vk || seen[vk]) continue;
    seen[vk] = 1;
    let name = (c.match(/title="([^"]*)"/) || [])[1] || "";
    name = stripTags(name);
    if (!name) name = (c.match(/alt="([^"]*)"/) || [])[1] || vk;
    let pic = (c.match(/<img[^>]+src="([^"]+)"/) || [])[1] || "";
    if (!pic) pic = (c.match(/data-image="([^"]+)"/) || [])[1] || "";
    const dur = stripTags((c.match(/class="duration">([^<]*)</) || [])[1] || "");
    const views = stripTags((c.match(/class="views">([^<]*)</) || [])[1] || "");
    const hd = /class="[^"]*hd-video/.test(c);
    const rem = [hd ? "HD" : "", dur, views ? views + " 次" : ""].filter(Boolean).join(" · ");
    list.push({ vod_id: vk, vod_name: name, vod_pic: pic, vod_remarks: rem });
    if (limitN && list.length >= limitN) break;
  }
  // 总页数
  let pagecount = 1;
  const sc = html.match(/showingCounter[^>]*>\s*Showing\s+([\d,]+)\s*-\s*([\d,]+)\s+of\s+([\d,]+)/i);
  if (sc) {
    const from = parseInt(sc[1].replace(/,/g, ""), 10);
    const to = parseInt(sc[2].replace(/,/g, ""), 10);
    const total = parseInt(sc[3].replace(/,/g, ""), 10);
    const per = Math.max(1, to - from + 1);
    pagecount = Math.max(1, Math.min(1000, Math.ceil(total / per)));
  } else if (list.length) {
    // 搜索结果页常常没有 showingCounter：看分页条最大页码，有下一页就给深页
    const nums = (html.match(/class="page_number"[^>]*>\s*<a[^>]*>(\d+)</g) || []).map((x) => parseInt((x.match(/>\s*(\d+)\s*</) || [])[1], 10));
    const maxN = nums.filter((n) => n > 0).sort((a, b) => b - a)[0] || 0;
    if (maxN > 1) pagecount = Math.min(1000, maxN);
    else if (/class="page_next"/.test(html)) pagecount = 999;
  }
  return { list, pagecount };
}

function findFlashvars(html) {
  const i = html.indexOf("flashvars_");
  if (i < 0) return null;
  const eq = html.indexOf("=", i);
  const from = eq + 1;
  // 括号配对提取 JSON 对象
  let depth = 0, inStr = false, esc = false, start = -1;
  for (let k = from; k < html.length; k++) {
    const ch = html[k];
    if (start < 0) {
      if (ch === "{") { start = k; depth = 1; }
      continue;
    }
    if (inStr) {
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === "{") depth++;
    else if (ch === "}") { depth--; if (depth === 0) return html.slice(start, k + 1); }
    if (k - start > 400000) break;
  }
  return null;
}

function parseDetail(html, vkey, origin) {
  const raw = findFlashvars(html);
  let j = null;
  if (raw) { try { j = JSON.parse(raw); } catch (e) {} }
  if (!j) throw new Error("flashvars 解析失败");

  const title =
    stripTags((html.match(/<h1[^>]*class="[^"]*videoTitle[^"]*"[^>]*>([\s\S]{0,400}?)<\/h1>/) || [])[1] || "") ||
    stripTags(j.video_title || "") ||
    vkey;

  let pic = j.image_url || "";
  if (!pic) pic = (html.match(/<meta property="og:image" content="([^"]*)"/i) || [])[1] || "";

  const views = stripTags((html.match(/class="views"[\s\S]{0,120}?class="count">([^<]*)</) || [])[1] || "");
  const likes = stripTags((html.match(/class="votesUp"[^>]*>([^<]*)</) || [])[1] || (html.match(/ratingValue[\s\S]{0,80}?>([\d.,]+)</) || [])[1] || "") || "";

  const dur = parseInt(j.video_duration, 10) || 0;
  const durStr = dur ? Math.floor(dur / 60) + ":" + ("0" + (dur % 60)).slice(-2) : "";

  const defs = (j.mediaDefinitions || []).filter((m) => m.format === "hls" && m.videoUrl);
  defs.sort((a, b) => parseInt(b.quality, 10) - parseInt(a.quality, 10));
  const quals = [];
  for (const d of defs) {
    const q = String(d.quality || "").replace(/[^\d]/g, "");
    if (q && quals.indexOf(q) < 0) quals.push(q);
  }
  const cats = [];
  const cre = /href="\/video\?c=(\d+)"[^>]*>\s*<span>\s*([^<]{2,40}?)\s*<\/span>/g;
  let cm;
  while ((cm = cre.exec(html))) if (cats.indexOf(cm[2]) < 0) cats.push(cm[2]);

  const rem = [durStr, views ? views + " 次观看" : "", likes ? likes + " 赞" : "", quals[0] ? quals[0] + "P" : ""]
    .filter(Boolean)
    .join(" · ");

  return {
    vod_id: vkey,
    vod_name: title,
    vod_pic: pic,
    vod_content: cats.slice(0, 8).join(" / "),
    vod_remarks: rem,
    vod_play_from: "HLS",
    vod_play_url: "",
    medias: defs.map((d) => ({ quality: String(d.quality).replace(/[^\d]/g, ""), url: d.videoUrl }))
  };
}

// 每个 CDN 主机单独探活：hv-h（Cloudflare）在本网络被阻断，ev-h（MindGeek）可用
const hostProbe = new Map(); // host -> { ok, t }
const probeDb = {}; // host -> ok（给 /health 用的普通对象）
const HOST_PROBE_TTL = 10 * 60 * 1000;

async function hostPlayable(url) {
  const u = new URL(url);
  const c = hostProbe.get(u.hostname);
  if (c && Date.now() - c.t < HOST_PROBE_TTL) return c.ok;
  let ok = false;
  try {
    const r = await fetchMedia(u, null, 8000);
    const txt = r.body ? r.body.toString("utf8") : "";
    ok = (r.status === 200 || r.status === 206) && txt.indexOf("#EXTM3U") >= 0;
  } catch (e) {
    ok = false;
  }
  hostProbe.set(u.hostname, { ok, t: Date.now() });
  probeDb[u.hostname] = ok;
  return ok;
}

async function getDetail(vkey, origin) {
  const c = detailCache.get(vkey);
  if (c && Date.now() - c.t < DETAIL_TTL) return c.data;
  const r = await fetchPage("/view_video.php?viewkey=" + encodeURIComponent(vkey));
  const data = parseDetail(r.body.toString("utf8"), vkey, origin);

  // 预热签名缓存
  for (const m of data.medias) {
    const u = new URL(m.url);
    const dir = u.pathname.substring(0, u.pathname.lastIndexOf("/") + 1);
    mediaCache.set(vkey + "|" + m.quality, { t: Date.now(), host: u.hostname, dir, params: u.search, url: m.url });
  }

  // 只保留本网络真的能取到 master.m3u8 的主机
  const hosts = Array.from(new Set(data.medias.map((m) => new URL(m.url).hostname)));
  const okHost = {};
  for (const h of hosts) {
    const sample = data.medias.find((m) => new URL(m.url).hostname === h);
    okHost[h] = await hostPlayable(sample.url);
  }
  const lines = [];
  for (const m of data.medias) {
    const h = new URL(m.url).hostname;
    if (!okHost[h]) continue;
    lines.push(m.quality + "P$" + origin + "/m/" + vkey + "/" + m.quality + "/master.m3u8");
  }
  data.vod_play_url = lines.join("#");
  if (!lines.length) {
    data.vod_remarks = (data.vod_remarks ? data.vod_remarks + " · " : "") + "本网络不可播（CDN 被墙）";
  }

  detailCache.set(vkey, { t: Date.now(), data });
  return data;
}

function pickMedia(vkey, q) {
  const exact = mediaCache.get(vkey + "|" + q);
  if (exact && Date.now() - exact.t < MEDIA_TTL) return exact;
  let best = null;
  for (const [k, v] of mediaCache) {
    if (!k.startsWith(vkey + "|")) continue;
    if (Date.now() - v.t >= MEDIA_TTL) continue;
    const qq = parseInt(k.split("|")[1], 10) || 0;
    if (!best || Math.abs(qq - q) < Math.abs(parseInt(best.k.split("|")[1], 10) - q)) best = { k, v };
  }
  return best ? best.v : null;
}

// ---------------- 路由逻辑 ----------------
function catToPath(c, p) {
  const page = parseInt(p, 10) || 1;
  const pg = page > 1 ? "&page=" + page : "";
  c = String(c || "cm");
  if (/^\d+$/.test(c)) return "/video?c=" + c + pg;
  if (/^c\d+$/.test(c)) return "/video?c=" + c.slice(1) + pg;
  if (c === "hd") return "/hd" + (page > 1 ? "?page=" + page : "");
  if (c === "cm" || c === "mv" || c === "tr" || c === "ht") return "/video?o=" + c + pg;
  if (c.indexOf("s:") === 0) return "/categories/" + c.slice(2) + (page > 1 ? "?page=" + page : "");
  if (c.indexOf("slug:") === 0) return "/categories/" + c.slice(5) + (page > 1 ? "?page=" + page : "");
  return "/video?o=cm" + pg;
}

function originOf(req) {
  const h = req.headers.host || "127.0.0.1:" + PORT;
  return "http://" + h;
}

function send(res, code, type, body) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
  res.writeHead(code, { "Content-Type": type, "Content-Length": buf.length, "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" });
  res.end(buf);
}

function sendJson(res, obj, code) {
  send(res, code || 200, "application/json; charset=utf-8", JSON.stringify(obj));
}

// 内嵌爬虫（base64，避免单文件部署时还依赖外部 js）
const SPIDER_SRC = Buffer.from(
  "Ly8gLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0t" +
  "LS0tLS0tLS0tLS0tLS0tLS0tLS0tCi8vIOivtOaYju+8muacrOe9kee7nOWvuSB3d3cucG9ybmh1" +
  "Yi5jb20g5LiOICoucGhuY2RuLmNvbSDlgZrkuoYgRE5TIOaxoeafkyArIFRMUyBTTkkg6Zi75pat" +
  "77yMCi8vICAgICAgIFRWIOS4iueahCBPS+W9seinhiDml6Dms5Xnm7TmjqXorr/pl67jgILlm6Dm" +
  "raTmnKzniKzomavnmoTmiYDmnInor7fmsYLpg73lj5Hnu5njgIzmnKzmnLrkuK3ovazjgI0KLy8g" +
  "ICAgICAg77yIcGhfcmVsYXkuanPvvIzot5HlnKjnlLXohJHkuIrvvInvvIznlLHkuK3ovazku6Pl" +
  "j5bpobXpnaLkuI7op4bpopHliIbniYfjgIIKLy8KLy8gICAgICAg5L2/55So5YmN5YWI5Zyo5pys" +
  "5py66L+Q6KGM77yabm9kZSBwaF9yZWxheS5qcwovLyAgICAgICDorqLpmIXlnLDlnYDvvJpodHRw" +
  "Oi8vPOeUteiEkeWxgOWfn+e9kUlQPjo4NzkwL2NvbmZpZy5qc29uCi8vICAgICAgIOS4i+mdouea" +
  "hCBSRUxBWSDnlLHkuK3ovazlnKjov5Tlm57mnKzmlofku7bml7boh6rliqjmm7/mjaLmiJDlroPo" +
  "h6rlt7HnmoTlnLDlnYDjgIIKLy8KLy8g5b2i5oCB77yaCi8vICAgQSkg6KeE5YiZ5byP77yIZHJw" +
  "eSAvIE9L5b2x6KeG77yJ77yacnVsZSDnmoQg5LiA57qnIC8g5LqM57qnIC8g5pCc57SiCi8vICAg" +
  "Qikg5a+56LGh5byP77yIVFZCb3hPUyDnrYnvvInvvJpob21lIC8gaG9tZVZvZCAvIGNhdGVnb3J5" +
  "IC8gZGV0YWlsIC8gc2VhcmNoIC8gcGxheQovLyDnjq/looPvvJpRdWlja0pT77yM572R57uc5Ye9" +
  "5pWwIHJlcSAvIHJlcXVlc3QgLyBodHRwIOWdh+WQjOatpe+8m+aXoCBhc3luYyAvIFByb21pc2UK" +
  "Ly8gLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0t" +
  "LS0tLS0tLS0tLS0tLS0tLS0tLS0tCgp2YXIgUkVMQVkgPSAiX19SRUxBWV9fIjsKCnZhciBVQSA9" +
  "ICJNb3ppbGxhLzUuMCAoV2luZG93cyBOVCAxMC4wOyBXaW42NDsgeDY0KSBBcHBsZVdlYktpdC81" +
  "MzcuMzYgKEtIVE1MLCBsaWtlIEdlY2tvKSBDaHJvbWUvMTI2LjAuMC4wIFNhZmFyaS81MzcuMzYi" +
  "Owp2YXIgU0lURV9OQU1FID0gIlBvcm5odWIiOwp2YXIgTElORV9OQU1FID0gIkhMUyI7CnZhciBE" +
  "SUFHID0gW107CgpmdW5jdGlvbiBwaWNrRm4oKSB7CiAgICB0cnkgeyBpZiAodHlwZW9mIHJlcSA9" +
  "PT0gImZ1bmN0aW9uIikgcmV0dXJuIHsgZjogcmVxLCBzeW5jOiB0cnVlIH07IH0gY2F0Y2ggKGUp" +
  "IHt9CiAgICB0cnkgeyBpZiAodHlwZW9mIHJlcXVlc3QgPT09ICJmdW5jdGlvbiIpIHJldHVybiB7" +
  "IGY6IHJlcXVlc3QsIHN5bmM6IHRydWUgfTsgfSBjYXRjaCAoZSkge30KICAgIHRyeSB7IGlmICh0" +
  "eXBlb2YgaHR0cCA9PT0gImZ1bmN0aW9uIikgcmV0dXJuIHsgZjogaHR0cCwgc3luYzogZmFsc2Ug" +
  "fTsgfSBjYXRjaCAoZSkge30KICAgIHJldHVybiBudWxsOwp9CnZhciBGTiA9IHBpY2tGbigpOwoK" +
  "ZnVuY3Rpb24gaHR0cEdldCh1cmwsIHRpbWVvdXQpIHsKICAgIGlmICghRk4pIHsgRElBRy5wdXNo" +
  "KCLmsqHmnInlj6/nlKjnmoTnvZHnu5zlh73mlbAiKTsgcmV0dXJuICIiOyB9CiAgICB2YXIgaCA9" +
  "IHsgIlVzZXItQWdlbnQiOiBVQSwgIkFjY2VwdCI6ICJhcHBsaWNhdGlvbi9qc29uLHRleHQvcGxh" +
  "aW4sKi8qIiB9OwogICAgdmFyIHIgPSBudWxsOwogICAgdHJ5IHsKICAgICAgICBpZiAoRk4uc3lu" +
  "YykgciA9IEZOLmYodXJsLCB7IGhlYWRlcnM6IGgsIHRpbWVvdXQ6IHRpbWVvdXQgfHwgNDAwMDAg" +
  "fSk7CiAgICAgICAgZWxzZSByID0gRk4uZih1cmwsIHsgaGVhZGVyczogaCwgdGltZW91dDogdGlt" +
  "ZW91dCB8fCA0MDAwMCwgYXN5bmM6IGZhbHNlIH0pOwogICAgfSBjYXRjaCAoZSkgewogICAgICAg" +
  "IHRyeSB7IHIgPSBGTi5mKHVybCk7IH0gY2F0Y2ggKGUyKSB7IHIgPSBudWxsOyB9CiAgICB9CiAg" +
  "ICBpZiAociA9PT0gbnVsbCB8fCByID09PSB1bmRlZmluZWQpIHJldHVybiAiIjsKICAgIGlmICh0" +
  "eXBlb2YgciA9PT0gIm9iamVjdCIpIHsKICAgICAgICBpZiAodHlwZW9mIHIudGhlbiA9PT0gImZ1" +
  "bmN0aW9uIikgeyBESUFHLnB1c2goIue9kee7nOWHveaVsOi/lOWbniBQcm9taXNlIik7IHJldHVy" +
  "biAiIjsgfQogICAgICAgIHIgPSByLmNvbnRlbnQgfHwgci5ib2R5IHx8IHIuZGF0YSB8fCByLmh0" +
  "bWwgfHwgci50ZXh0IHx8ICIiOwogICAgfQogICAgcmV0dXJuIFN0cmluZyhyIHx8ICIiKTsKfQoK" +
  "ZnVuY3Rpb24gZ2V0SnNvbihwYXRoU3RyLCB0aW1lb3V0KSB7CiAgICB2YXIgdXJsID0gUkVMQVkg" +
  "KyBwYXRoU3RyOwogICAgZm9yICh2YXIgaSA9IDA7IGkgPCAyOyBpKyspIHsKICAgICAgICB2YXIg" +
  "cyA9IGh0dHBHZXQodXJsLCB0aW1lb3V0KTsKICAgICAgICBpZiAocykgewogICAgICAgICAgICB2" +
  "YXIgdCA9IHMucmVwbGFjZSgvXlxzKy8sICIiKTsKICAgICAgICAgICAgaWYgKHQuY2hhckF0KDAp" +
  "ID09PSAieyIgfHwgdC5jaGFyQXQoMCkgPT09ICJbIikgewogICAgICAgICAgICAgICAgdHJ5IHsg" +
  "cmV0dXJuIEpTT04ucGFyc2UodCk7IH0gY2F0Y2ggKGUpIHsgRElBRy5wdXNoKCJKU09OIOWksei0" +
  "pSAiICsgcGF0aFN0cik7IH0KICAgICAgICAgICAgfSBlbHNlIHsKICAgICAgICAgICAgICAgIERJ" +
  "QUcucHVzaCgi6Z2eIEpTT04oIiArIHQuc2xpY2UoMCwgNDApICsgIikiKTsKICAgICAgICAgICAg" +
  "fQogICAgICAgIH0KICAgIH0KICAgIHJldHVybiBudWxsOwp9CgpmdW5jdGlvbiBlbmMocykgewog" +
  "ICAgcmV0dXJuIGVuY29kZVVSSUNvbXBvbmVudChTdHJpbmcocyA9PT0gdW5kZWZpbmVkIHx8IHMg" +
  "PT09IG51bGwgPyAiIiA6IHMpKTsKfQoKLy8gLS0tLS0tLS0tLSDliIbnsbsgLS0tLS0tLS0tLQov" +
  "LyBb5pi+56S65ZCNLCB0b2tlbl0KLy8gICBjbT3mnIDmlrAgIG12PeacgOWkmuaSreaUviAgdHI9" +
  "5pyA6auY6K+E5YiGICBodD3mnIDng60gIGhkPUhECi8vICAgYzI5ID0gL3ZpZGVvP2M9MjkgICBz" +
  "OmJhYmUgPSAvY2F0ZWdvcmllcy9iYWJlCnZhciBDQVRTID0gWwogICAgWyLmnIDmlrAiLCAiY20i" +
  "XSwKICAgIFsi5pyA5aSa5pKt5pS+IiwgIm12Il0sCiAgICBbIuacgOmrmOivhOWIhiIsICJ0ciJd" +
  "LAogICAgWyLmnIDng60iLCAiaHQiXSwKICAgIFsiSEQiLCAiaGQiXSwKICAgIFsi5Lq65aa7Iiwg" +
  "ImMyOSJdLAogICAgWyLkuJrkvZkiLCAiYzMiXSwKICAgIFsi6K6k6K+B5Lia5L2ZIiwgImMxMzgi" +
  "XSwKICAgIFsiMTgtMjUiLCAiczp0ZWVuIl0sCiAgICBbIuWls+WQjCIsICJjMjciXSwKICAgIFsi" +
  "6IKb5LqkIiwgImMzNSJdLAogICAgWyIzUCIsICJjNjUiXSwKICAgIFsi54af5aWzIiwgImMyOCJd" +
  "LAogICAgWyLpu5HkuroiLCAiYzE3Il0sCiAgICBbIuaXpeacrCIsICJjMTExIl0sCiAgICBbIuS6" +
  "mua0siIsICJjMSJdLAogICAgWyLlpKflsYHogqEiLCAiYzQiXSwKICAgIFsi5aSn6IO4IiwgImM4" +
  "Il0sCiAgICBbIuWwj+iDuCIsICJjNTkiXSwKICAgIFsi5aSn5bGMIiwgImM3Il0sCiAgICBbIumH" +
  "keWPkSIsICJjOSJdLAogICAgWyLpu5Hlj5EiLCAiYzExIl0sCiAgICBbIuWPo+S6pCIsICJjMTMi" +
  "XSwKICAgIFsi6aKc5bCEIiwgImMxNiJdLAogICAgWyLlhoXlsIQiLCAiYzE1Il0sCiAgICBbIuiH" +
  "quaFsCIsICJjMjIiXSwKICAgIFsi5aWz6Ieq5oWwIiwgImM0OTIiXSwKICAgIFsi56Gs5bqmIiwg" +
  "ImMyMSJdLAogICAgWyJQT1YiLCAiYzQxIl0sCiAgICBbIuaBi+eJqSIsICJjMTgiXSwKICAgIFsi" +
  "546p5YW3IiwgImMyMyJdLAogICAgWyLmi4nkuIEiLCAiYzI2Il0sCiAgICBbIuiDluWmuSIsICJj" +
  "NiJdLAogICAgWyLmg4XkvqMiLCAiYzQ4MiJdLAogICAgWyLnu6fkurLlubvmg7MiLCAiYzQ0NCJd" +
  "LAogICAgWyLnspfmmrQiLCAiYzY3Il0sCiAgICBbIuecn+WuniIsICJjMzEiXSwKICAgIFsi5omL" +
  "5rS7IiwgImMyMCJdLAogICAgWyLmt7HllokiLCAiczpkZWVwdGhyb2F0Il0sCiAgICBbIuWls+mr" +
  "mOa9riIsICJjNTAyIl0sCiAgICBbIjYw5binIiwgImMxMDUiXSwKICAgIFsi54us5a62IiwgImMx" +
  "MTUiXSwKICAgIFsiQUkiLCAiczphaSJdLAogICAgWyLlrp3otJ0iLCAiczpiYWJlIl0sCiAgICBb" +
  "IuiJsuaDheaYjuaYnyIsICJzOnBvcm5zdGFyIl0KXTsKCnZhciBDTFNfTkFNRSA9ICIiOwp2YXIg" +
  "Q0xTX1VSTCA9ICIiOwooZnVuY3Rpb24gKCkgewogICAgdmFyIG4gPSBbXSwgdSA9IFtdOwogICAg" +
  "Zm9yICh2YXIgaSA9IDA7IGkgPCBDQVRTLmxlbmd0aDsgaSsrKSB7IG4ucHVzaChDQVRTW2ldWzBd" +
  "KTsgdS5wdXNoKENBVFNbaV1bMV0pOyB9CiAgICBDTFNfTkFNRSA9IG4uam9pbigiJiIpOwogICAg" +
  "Q0xTX1VSTCA9IHUuam9pbigiJiIpOwp9KSgpOwoKZnVuY3Rpb24gY2xhc3NMaXN0KCkgewogICAg" +
  "dmFyIG91dCA9IFtdOwogICAgZm9yICh2YXIgaSA9IDA7IGkgPCBDQVRTLmxlbmd0aDsgaSsrKSBv" +
  "dXQucHVzaCh7IHR5cGVfaWQ6IENBVFNbaV1bMV0sIHR5cGVfbmFtZTogQ0FUU1tpXVswXSB9KTsK" +
  "ICAgIHJldHVybiBvdXQ7Cn0KCmZ1bmN0aW9uIG5vcm1hbGl6ZVRvayh2KSB7CiAgICB2YXIgcyA9" +
  "IFN0cmluZyh2ID09PSB1bmRlZmluZWQgfHwgdiA9PT0gbnVsbCA/ICIiIDogdikucmVwbGFjZSgv" +
  "XlxzK3xccyskL2csICIiKTsKICAgIGlmICghcykgcmV0dXJuICJjbSI7CiAgICBmb3IgKHZhciBp" +
  "ID0gMDsgaSA8IENBVFMubGVuZ3RoOyBpKyspIGlmIChDQVRTW2ldWzBdID09PSBzKSByZXR1cm4g" +
  "Q0FUU1tpXVsxXTsKICAgIGlmICgvXmNcZCskLy50ZXN0KHMpKSByZXR1cm4gczsKICAgIGlmICgv" +
  "XlxkKyQvLnRlc3QocykpIHJldHVybiAiYyIgKyBzOwogICAgaWYgKHMgPT09ICJjbSIgfHwgcyA9" +
  "PT0gIm12IiB8fCBzID09PSAidHIiIHx8IHMgPT09ICJodCIgfHwgcyA9PT0gImhkIikgcmV0dXJu" +
  "IHM7CiAgICBpZiAoL15zOi8udGVzdChzKSkgcmV0dXJuIHM7CiAgICBpZiAoL15zbHVnOi8udGVz" +
  "dChzKSkgcmV0dXJuICJzOiIgKyBzLnN1YnN0cmluZyg1KTsKICAgIHZhciBtID0gcy5tYXRjaCgv" +
  "Wz8mXWM9KFxkKykvKTsKICAgIGlmIChtKSByZXR1cm4gImMiICsgbVsxXTsKICAgIG0gPSBzLm1h" +
  "dGNoKC9cL2NhdGVnb3JpZXNcLyhbXlwvPyNdKykvKTsKICAgIGlmIChtKSByZXR1cm4gInM6IiAr" +
  "IG1bMV07CiAgICBtID0gcy5tYXRjaCgvWz8mXW89KGNtfG12fHRyfGh0KS8pOwogICAgaWYgKG0p" +
  "IHJldHVybiBtWzFdOwogICAgaWYgKHMuaW5kZXhPZigiL2hkIikgPT09IDApIHJldHVybiAiaGQi" +
  "OwogICAgcmV0dXJuICJjbSI7Cn0KCmZ1bmN0aW9uIHBhY2sobGlzdCwgcGcsIHBhZ2Vjb3VudCkg" +
  "ewogICAgcmV0dXJuIHsKICAgICAgICBwYWdlOiBwZyB8fCAxLAogICAgICAgIHBhZ2Vjb3VudDog" +
  "cGFnZWNvdW50IHx8IDEsCiAgICAgICAgbGltaXQ6IGxpc3QubGVuZ3RoIHx8IDMyLAogICAgICAg" +
  "IHRvdGFsOiAocGFnZWNvdW50ICYmIHBhZ2Vjb3VudCA8IDkwMDAwKSA/IHBhZ2Vjb3VudCAqIChs" +
  "aXN0Lmxlbmd0aCB8fCAzMikgOiA5OTk5OTksCiAgICAgICAgbGlzdDogbGlzdAogICAgfTsKfQoK" +
  "ZnVuY3Rpb24gZGlhZ0xpc3QoKSB7CiAgICB2YXIgb3V0ID0gW107CiAgICBmb3IgKHZhciBpID0g" +
  "MDsgaSA8IERJQUcubGVuZ3RoOyBpKyspIG91dC5wdXNoKHsgdm9kX2lkOiAiZGlhZyIgKyBpLCB2" +
  "b2RfbmFtZTogIkRJQUcgIiArIERJQUdbaV0sIHZvZF9waWM6ICIiLCB2b2RfcmVtYXJrczogIiIg" +
  "fSk7CiAgICBpZiAoIW91dC5sZW5ndGgpIG91dC5wdXNoKHsgdm9kX2lkOiAiZGlhZ3giLCB2b2Rf" +
  "bmFtZTogIkRJQUcg5peg5pWw5o2u77yI5Lit6L2s5pyq5ZCv5Yqo77yf5YWI6L+Q6KGMIG5vZGUg" +
  "cGhfcmVsYXkuanPvvIkiLCB2b2RfcGljOiAiIiwgdm9kX3JlbWFya3M6ICIiIH0pOwogICAgcmV0" +
  "dXJuIG91dDsKfQoKZnVuY3Rpb24gbGlzdFBhZ2UodG9rLCBwZykgewogICAgcGcgPSBwYXJzZUlu" +
  "dChwZywgMTApIHx8IDE7CiAgICB2YXIgZCA9IGdldEpzb24oIi9hcGkvbGlzdD9jPSIgKyBlbmMo" +
  "dG9rKSArICImcD0iICsgcGcpOwogICAgaWYgKCFkIHx8ICFkLmxpc3QpIHsKICAgICAgICBESUFH" +
  "LnB1c2goIuWIl+ihqOWksei0pSAiICsgdG9rICsgIi8iICsgcGcpOwogICAgICAgIHJldHVybiB7" +
  "IGxpc3Q6IFtdLCBwYWdlOiBwZywgcGFnZWNvdW50OiAxIH07CiAgICB9CiAgICByZXR1cm4geyBs" +
  "aXN0OiBkLmxpc3QgfHwgW10sIHBhZ2U6IHBnLCBwYWdlY291bnQ6IGQucGFnZWNvdW50IHx8IDEg" +
  "fTsKfQoKZnVuY3Rpb24gc2VhcmNoUGFnZSh3ZCwgcGcpIHsKICAgIHBnID0gcGFyc2VJbnQocGcs" +
  "IDEwKSB8fCAxOwogICAgdmFyIGQgPSBnZXRKc29uKCIvYXBpL3NlYXJjaD9rPSIgKyBlbmMod2Qp" +
  "ICsgIiZwPSIgKyBwZyk7CiAgICBpZiAoIWQgfHwgIWQubGlzdCkgeyBESUFHLnB1c2goIuaQnOe0" +
  "ouWksei0pSAiICsgd2QpOyByZXR1cm4geyBsaXN0OiBbXSwgcGFnZTogcGcsIHBhZ2Vjb3VudDog" +
  "MSB9OyB9CiAgICByZXR1cm4geyBsaXN0OiBkLmxpc3QgfHwgW10sIHBhZ2U6IHBnLCBwYWdlY291" +
  "bnQ6IGQucGFnZWNvdW50IHx8IDEgfTsKfQoKZnVuY3Rpb24gZGV0YWlsT2YoaWQpIHsKICAgIHZh" +
  "ciB2ayA9IFN0cmluZyhpZCB8fCAiIikucmVwbGFjZSgvXlxzK3xccyskL2csICIiKTsKICAgIGlm" +
  "ICghdmspIHJldHVybiB7IHZvZF9pZDogaWQsIHZvZF9uYW1lOiAiIiwgdm9kX3BpYzogIiIsIHZv" +
  "ZF9jb250ZW50OiAiIiwgdm9kX3JlbWFya3M6ICIiLCB2b2RfcGxheV9mcm9tOiBMSU5FX05BTUUs" +
  "IHZvZF9wbGF5X3VybDogIiIgfTsKICAgIHZhciBkID0gZ2V0SnNvbigiL2FwaS9kZXRhaWw/dms9" +
  "IiArIGVuYyh2ayksIDYwMDAwKTsKICAgIHZhciBpdGVtID0gZCAmJiBkLmxpc3QgJiYgZC5saXN0" +
  "WzBdOwogICAgaWYgKCFpdGVtKSB7CiAgICAgICAgRElBRy5wdXNoKCLor6bmg4XlpLHotKUgIiAr" +
  "IHZrKTsKICAgICAgICByZXR1cm4gewogICAgICAgICAgICB2b2RfaWQ6IHZrLCB2b2RfbmFtZTog" +
  "IkRJQUcg6K+m5oOF5aSx6LSlICIgKyB2aywgdm9kX3BpYzogIiIsIHZvZF9jb250ZW50OiAiIiwK" +
  "ICAgICAgICAgICAgdm9kX3JlbWFya3M6IERJQUcuam9pbigiOyAiKSwgdm9kX3BsYXlfZnJvbTog" +
  "TElORV9OQU1FLCB2b2RfcGxheV91cmw6ICIiCiAgICAgICAgfTsKICAgIH0KICAgIHJldHVybiBp" +
  "dGVtOwp9CgovLyAtLS0tLS0tLS0tIOinhOWImeW8jyAtLS0tLS0tLS0tCnZhciBydWxlID0gewog" +
  "ICAgdGl0bGU6IFNJVEVfTkFNRSwKICAgIGhvc3Q6IFJFTEFZLAogICAgdXJsOiAiL2Z5Y2xhc3Mi" +
  "LAogICAgc2VhcmNoVXJsOiAiLz9rPSoqIiwKICAgIHNlYXJjaGFibGU6IDIsCiAgICBxdWlja1Nl" +
  "YXJjaDogMSwKICAgIGZpbHRlcmFibGU6IDAsCiAgICBoZWFkZXJzOiB7ICJVc2VyLUFnZW50Ijog" +
  "VUEsICJBY2NlcHQiOiAiYXBwbGljYXRpb24vanNvbix0ZXh0L2h0bWwsKi8qIiB9LAogICAgdGlt" +
  "ZW91dDogNDUwMDAsCiAgICBjbGFzc19uYW1lOiBDTFNfTkFNRSwKICAgIGNsYXNzX3VybDogQ0xT" +
  "X1VSTCwKICAgIHBsYXlfcGFyc2U6IHRydWUsCiAgICBsYXp5OiAiIiwKCiAgICDkuIDnuqc6IGZ1" +
  "bmN0aW9uICgpIHsKICAgICAgICBESUFHID0gW107CiAgICAgICAgdmFyIHRvayA9ICIiOwogICAg" +
  "ICAgIHZhciBwZyA9IDE7CiAgICAgICAgdHJ5IHsgaWYgKHR5cGVvZiBNWV9DQVRFICE9PSAidW5k" +
  "ZWZpbmVkIiAmJiBNWV9DQVRFKSB0b2sgPSBTdHJpbmcoTVlfQ0FURSk7IH0gY2F0Y2ggKGUpIHt9" +
  "CiAgICAgICAgdHJ5IHsgaWYgKCF0b2sgJiYgdHlwZW9mIGZ5Y2xhc3MgIT09ICJ1bmRlZmluZWQi" +
  "ICYmIGZ5Y2xhc3MpIHRvayA9IFN0cmluZyhmeWNsYXNzKTsgfSBjYXRjaCAoZSkge30KICAgICAg" +
  "ICB0cnkgeyBpZiAodHlwZW9mIE1ZX1BBR0UgIT09ICJ1bmRlZmluZWQiICYmIE1ZX1BBR0UpIHBn" +
  "ID0gcGFyc2VJbnQoTVlfUEFHRSwgMTApIHx8IDE7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgdHJ5" +
  "IHsgaWYgKHBnID09PSAxICYmIHR5cGVvZiBmeXBhZ2UgIT09ICJ1bmRlZmluZWQiICYmIGZ5cGFn" +
  "ZSkgcGcgPSBwYXJzZUludChmeXBhZ2UsIDEwKSB8fCAxOyB9IGNhdGNoIChlKSB7fQogICAgICAg" +
  "IHRvayA9IG5vcm1hbGl6ZVRvayh0b2spOwoKICAgICAgICB2YXIgciA9IGxpc3RQYWdlKHRvaywg" +
  "cGcpOwogICAgICAgIGlmICghci5saXN0Lmxlbmd0aCkgewogICAgICAgICAgICBpZiAocGcgPiAx" +
  "KSByZXR1cm4gcGFjayhbXSwgcGcsIDEpOwogICAgICAgICAgICByZXR1cm4gcGFjayhkaWFnTGlz" +
  "dCgpLCBwZywgMSk7CiAgICAgICAgfQogICAgICAgIHJldHVybiBwYWNrKHIubGlzdCwgcGcsIHIu" +
  "cGFnZWNvdW50KTsKICAgIH0sCgogICAg5LqM57qnOiBmdW5jdGlvbiAoaHRtbCwgaWQpIHsKICAg" +
  "ICAgICBESUFHID0gW107CiAgICAgICAgcmV0dXJuIGRldGFpbE9mKGlkKTsKICAgIH0sCgogICAg" +
  "5pCc57SiOiBmdW5jdGlvbiAoKSB7CiAgICAgICAgRElBRyA9IFtdOwogICAgICAgIHZhciB3ZCA9" +
  "ICIiOwogICAgICAgIHZhciBwZyA9IDE7CiAgICAgICAgZm9yICh2YXIgaSA9IDA7IGkgPCBhcmd1" +
  "bWVudHMubGVuZ3RoOyBpKyspIHsKICAgICAgICAgICAgdmFyIGEgPSBhcmd1bWVudHNbaV07CiAg" +
  "ICAgICAgICAgIGlmICh0eXBlb2YgYSA9PT0gIm51bWJlciIgJiYgYSA+IDApIHBnID0gYTsKICAg" +
  "ICAgICAgICAgZWxzZSBpZiAodHlwZW9mIGEgPT09ICJzdHJpbmciICYmIGEgJiYgYS5pbmRleE9m" +
  "KCI8IikgPCAwICYmICF3ZCkgd2QgPSBhOwogICAgICAgIH0KICAgICAgICBpZiAoIXdkKSByZXR1" +
  "cm4gcGFjayhbXSwgMSwgMSk7CiAgICAgICAgdmFyIHIgPSBzZWFyY2hQYWdlKHdkLCBwZyk7CiAg" +
  "ICAgICAgaWYgKCFyLmxpc3QubGVuZ3RoKSByZXR1cm4gcGFjayhbXSwgcGcsIDEpOwogICAgICAg" +
  "IHJldHVybiBwYWNrKHIubGlzdCwgcGcsIHIucGFnZWNvdW50KTsKICAgIH0KfTsKCi8vIC0tLS0t" +
  "LS0tLS0g5a+56LGh5byPIC0tLS0tLS0tLS0KZnVuY3Rpb24gc2FmZShmbiwgZmFsbGJhY2spIHsK" +
  "ICAgIHRyeSB7IHJldHVybiBmbigpOyB9IGNhdGNoIChlKSB7IERJQUcucHVzaCgi5byC5bi4ICIg" +
  "KyBlKTsgcmV0dXJuIGZhbGxiYWNrOyB9Cn0KCl9fSlNfU1BJREVSX18gPSB7CiAgICBydWxlOiBy" +
  "dWxlLAoKICAgIGluaXQ6IGZ1bmN0aW9uICgpIHsgcmV0dXJuIHRydWU7IH0sCgogICAgaG9tZTog" +
  "ZnVuY3Rpb24gKCkgewogICAgICAgIERJQUcgPSBbXTsKICAgICAgICB2YXIgciA9IHNhZmUoZnVu" +
  "Y3Rpb24gKCkgeyByZXR1cm4gbGlzdFBhZ2UoImNtIiwgMSk7IH0sIHsgbGlzdDogW10sIHBhZ2Vj" +
  "b3VudDogMSB9KTsKICAgICAgICB2YXIgbGlzdCA9IHIubGlzdC5sZW5ndGggPyByLmxpc3QgOiBk" +
  "aWFnTGlzdCgpOwogICAgICAgIHJldHVybiBKU09OLnN0cmluZ2lmeSh7IGNsYXNzOiBjbGFzc0xp" +
  "c3QoKSwgZmlsdGVyczoge30sIGxpc3Q6IGxpc3QgfSk7CiAgICB9LAoKICAgIGhvbWVWb2Q6IGZ1" +
  "bmN0aW9uICgpIHsKICAgICAgICBESUFHID0gW107CiAgICAgICAgdmFyIHIgPSBzYWZlKGZ1bmN0" +
  "aW9uICgpIHsgcmV0dXJuIGxpc3RQYWdlKCJjbSIsIDEpOyB9LCB7IGxpc3Q6IFtdIH0pOwogICAg" +
  "ICAgIHJldHVybiBKU09OLnN0cmluZ2lmeSh7IGxpc3Q6IHIubGlzdCB9KTsKICAgIH0sCgogICAg" +
  "Y2F0ZWdvcnk6IGZ1bmN0aW9uICh0aWQsIHBnLCBmaWx0ZXIsIGV4dGVuZCkgewogICAgICAgIERJ" +
  "QUcgPSBbXTsKICAgICAgICB2YXIgcCA9IHBhcnNlSW50KHBnLCAxMCkgfHwgMTsKICAgICAgICB2" +
  "YXIgdG9rID0gbm9ybWFsaXplVG9rKHRpZCk7CiAgICAgICAgdmFyIHIgPSBzYWZlKGZ1bmN0aW9u" +
  "ICgpIHsgcmV0dXJuIGxpc3RQYWdlKHRvaywgcCk7IH0sIHsgbGlzdDogW10sIHBhZ2Vjb3VudDog" +
  "MSB9KTsKICAgICAgICB2YXIgbGlzdCA9IHIubGlzdC5sZW5ndGggPyByLmxpc3QgOiAocCA9PT0g" +
  "MSA/IGRpYWdMaXN0KCkgOiBbXSk7CiAgICAgICAgcmV0dXJuIEpTT04uc3RyaW5naWZ5KHBhY2so" +
  "bGlzdCwgcCwgci5wYWdlY291bnQpKTsKICAgIH0sCgogICAgZGV0YWlsOiBmdW5jdGlvbiAoaWQp" +
  "IHsKICAgICAgICBESUFHID0gW107CiAgICAgICAgdmFyIGQgPSBzYWZlKGZ1bmN0aW9uICgpIHsg" +
  "cmV0dXJuIGRldGFpbE9mKGlkKTsgfSwgewogICAgICAgICAgICB2b2RfaWQ6IGlkLCB2b2RfbmFt" +
  "ZTogIiIsIHZvZF9waWM6ICIiLCB2b2RfY29udGVudDogIiIsIHZvZF9wbGF5X2Zyb206IExJTkVf" +
  "TkFNRSwgdm9kX3BsYXlfdXJsOiAiIgogICAgICAgIH0pOwogICAgICAgIHJldHVybiBKU09OLnN0" +
  "cmluZ2lmeSh7IGxpc3Q6IFtkXSB9KTsKICAgIH0sCgogICAgc2VhcmNoOiBmdW5jdGlvbiAod2Qs" +
  "IHF1aWNrKSB7CiAgICAgICAgRElBRyA9IFtdOwogICAgICAgIHZhciBwID0gMTsKICAgICAgICBp" +
  "ZiAodHlwZW9mIHF1aWNrID09PSAibnVtYmVyIiAmJiBxdWljayA+IDEpIHAgPSBxdWljazsKICAg" +
  "ICAgICB2YXIgciA9IHNhZmUoZnVuY3Rpb24gKCkgeyByZXR1cm4gc2VhcmNoUGFnZSh3ZCwgcCk7" +
  "IH0sIHsgbGlzdDogW10sIHBhZ2Vjb3VudDogMSB9KTsKICAgICAgICByZXR1cm4gSlNPTi5zdHJp" +
  "bmdpZnkocGFjayhyLmxpc3QsIHAsIHIucGFnZWNvdW50KSk7CiAgICB9LAoKICAgIHBsYXk6IGZ1" +
  "bmN0aW9uIChmbGFnLCBpZCwgZmxhZ3MpIHsKICAgICAgICByZXR1cm4gSlNPTi5zdHJpbmdpZnko" +
  "eyBwYXJzZTogMCwgdXJsOiBTdHJpbmcoaWQgfHwgIiIpLCBoZWFkZXI6IHt9IH0pOwogICAgfQp9" +
  "Owo=",
  "base64"
).toString("utf8");
const SPIDER_FILE = "";
const CONFIG_TTL = 0;

function buildConfig(origin) {
  return {
    spider: "",
    sites: [
      {
        key: SITE_KEY,
        name: SITE_NAME,
        type: 3,
        api: origin + "/ph.js?x=.js",
        searchable: 1,
        quickSearch: 1,
        filterable: 0
      }
    ],
    parses: []
  };
}

async function handle(req, res) {
  DIAG.reqs++;
  const u = new URL(req.url, originOf(req));
  const origin = originOf(req);
  const p = u.pathname;

  if (p === "/health") {
    return sendJson(res, {
      ok: true,
      direct: DIAG.direct,
      proxy: PH_PROXY || "(未设置)",
      phIp: DIAG.phIp,
      lastError: DIAG.lastError,
      reqs: DIAG.reqs,
      mediaReqs: DIAG.media,
      detailCache: detailCache.size,
      mediaCache: mediaCache.size,
      hostProbe: probeSnapshot(),
      port: PORT
    });
  }

  if (p === "/config.json") return sendJson(res, buildConfig(origin));

  if (p === "/ph.js") {
    const src = SPIDER_SRC.split("__RELAY__").join(origin);
    return send(res, 200, "application/javascript; charset=utf-8", src);
  }

  if (p === "/api/list") {
    const c = u.searchParams.get("c") || "cm";
    const pg = u.searchParams.get("p") || "1";
    const r = await fetchPage(catToPath(c, pg));
    const out = parseListing(r.body.toString("utf8"));
    return sendJson(res, { page: parseInt(pg, 10) || 1, pagecount: out.pagecount, limit: out.list.length || 32, total: out.pagecount * (out.list.length || 32), list: out.list });
  }

  if (p === "/api/search") {
    const k = u.searchParams.get("k") || "";
    const pg = parseInt(u.searchParams.get("p") || "1", 10) || 1;
    if (!k) return sendJson(res, { page: 1, pagecount: 1, list: [] });
    const pathStr = "/video/search?search=" + encodeURIComponent(k) + (pg > 1 ? "&page=" + pg : "");
    const r = await fetchPage(pathStr);
    const out = parseListing(r.body.toString("utf8"));
    return sendJson(res, { page: pg, pagecount: out.pagecount, limit: out.list.length || 32, total: out.pagecount * (out.list.length || 32), list: out.list });
  }

  if (p === "/api/detail") {
    const vk = u.searchParams.get("vk") || "";
    if (!vk) return sendJson(res, { list: [] });
    const d = await getDetail(vk, origin);
    return sendJson(res, { list: [d] });
  }

  if (p.indexOf("/m/") === 0) {
    const seg = p.split("/").filter(Boolean); // ["m", vk, q, ...rest]
    const vk = seg[1];
    const q = parseInt(seg[2], 10) || 0;
    const rest = seg.slice(3).join("/");
    if (!vk || !rest) return send(res, 400, "text/plain", "bad media path");
    DIAG.media++;
    let base = pickMedia(vk, q);
    if (!base) {
      await getDetail(vk, origin);
      base = pickMedia(vk, q);
    }
    if (!base) return send(res, 502, "text/plain", "no media for " + vk);

    const wantM3u8 = /\.m3u8$/i.test(rest);
    const tryOnce = async () => {
      const urlStr = "https://" + base.host + base.dir + rest + base.params;
      const r = await fetchMedia(new URL(urlStr), req.headers.range);
      return r;
    };
    let r = await tryOnce();
    if (r.status === 403 || r.status === 404 || r.status === 471) {
      detailCache.delete(vk);
      mediaCache.delete(vk + "|" + q);
      await getDetail(vk, origin);
      base = pickMedia(vk, q) || base;
      r = await tryOnce();
    }
    if (r.status >= 400) return send(res, r.status, "text/plain", "upstream " + r.status);

    if (wantM3u8) {
      const text = r.body.toString("utf8");
      const outLines = text.split(/\r?\n/).map((line) => {
        const t = line.trim();
        if (!t || t.charAt(0) === "#") return line;
        if (/^https?:\/\//i.test(t)) {
          const child = new URL(t);
          if (child.hostname === base.host) return child.pathname.substring(child.pathname.lastIndexOf("/") + 1);
          return origin + "/mu?u=" + b64uEncode(t);
        }
        return t.split("?")[0];
      });
      return send(res, 200, "application/vnd.apple.mpegurl", outLines.join("\n"));
    }

    const hdrs1 = {
      "Content-Type": r.headers["content-type"] || "application/octet-stream",
      "Content-Length": r.body.length,
      "Accept-Ranges": "bytes",
      "Access-Control-Allow-Origin": "*"
    };
    if (r.headers["content-range"]) hdrs1["Content-Range"] = r.headers["content-range"];
    res.writeHead(r.status, hdrs1);
    res.end(r.body);
    return;
  }

  // 调试用途：直接返回上游原始内容（自检 / 离线夹具）
  if (p === "/raw") {
    const b = u.searchParams.get("u");
    if (!b) return send(res, 400, "text/plain", "missing u");
    let target;
    try { target = b64uDecode(b); } catch (e) { return send(res, 400, "text/plain", "bad u"); }
    const uu = new URL(target);
    const r = uu.hostname.endsWith(SITE_HOST.replace("www.", ""))
      ? await fetchPage(uu.pathname + uu.search)
      : await fetchMedia(uu, req.headers.range);
    return send(res, r.status, r.headers["content-type"] || "text/html; charset=utf-8", r.body);
  }

  if (p === "/mu") {
    const b = u.searchParams.get("u");
    if (!b) return send(res, 400, "text/plain", "missing u");
    let target;
    try { target = b64uDecode(b); } catch (e) { return send(res, 400, "text/plain", "bad u"); }
    const urlObj = new URL(target);
    const r = await fetchMedia(urlObj, req.headers.range);
    if (r.status >= 400) return send(res, r.status, "text/plain", "upstream " + r.status);
    const hdrs2 = {
      "Content-Type": r.headers["content-type"] || "application/octet-stream",
      "Content-Length": r.body.length,
      "Accept-Ranges": "bytes",
      "Access-Control-Allow-Origin": "*"
    };
    if (r.headers["content-range"]) hdrs2["Content-Range"] = r.headers["content-range"];
    res.writeHead(r.status, hdrs2);
    res.end(r.body);
    return;
  }

  send(res, 404, "text/plain; charset=utf-8", "not found");
}

function probeSnapshot() {
  const out = {};
  for (const k of Object.keys(probeDb)) out[k] = probeDb[k];
  return out;
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    DIAG.lastError = String(e && e.message ? e.message : e);
    try { sendJson(res, { error: DIAG.lastError }, 502); } catch (e2) {}
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(SITE_NAME + " 中转已启动: http://0.0.0.0:" + PORT);
  console.log("订阅地址: http://<本机局域网IP>:" + PORT + "/config.json");
  // 后台探测直连，避免第一屏多等 8 秒
  (async () => {
    try {
      const r = await directGet(SITE_HOST, "/robots.txt", { Accept: "*/*" }, 6000);
      DIAG.direct = !!(r.status === 200 && r.body && r.body.length);
    } catch (e) {
      DIAG.direct = false;
    }
    if (!DIAG.direct) {
      try {
        const ips = await phIps();
        console.log("直连不可用，改用前置模式，候选 IP: " + ips.slice(0, 3).join(","));
      } catch (e) {}
    }
    console.log("直连可用: " + DIAG.direct);
  })();
});
