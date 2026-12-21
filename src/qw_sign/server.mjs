// qw_sign/server.mjs —— 千问办公签名 sidecar（仅回环，不出网）
//
// 职责单一：把 Python 侧构造好的上游请求体，交给官方 wasm 签名，回吐
// {url, headers, body} 三个字段。转发、账号池、冷却、审计全部留在 Python，
// 这样反代策略与其它平台保持同一套治理逻辑。
//
// 启动：node server.mjs           （端口取 QW_SIGN_PORT，默认 8798）
// 鉴权：Qw-Sign-Token 请求头必须等于环境变量 QW_SIGN_TOKEN（未设置则不校验）
import http from "node:http";
import os from "node:os";
import { prepareInfer } from "./signer.mjs";

const PORT = Number(process.env.QW_SIGN_PORT || 8798);
const HOST = "127.0.0.1";
// 固定默认值而非随机：后端重启后要能复用已在跑的 sidecar，随机值会让旧实例 401、
// 新实例又抢不到端口。仅做「本机其它程序误调」的轻量隔离，不承担鉴权职责。
const TOKEN = process.env.QW_SIGN_TOKEN || "dashboard-local-sign";
const MAX_BODY = 16 * 1024 * 1024;
const GATEWAY = "https://gateway.qwenwork.cn";
const INFER_PATH = "/algo/api/v2/service/pro/sse/agent_chat_generation";
const FALLBACK_VERSION = "2.1.0";

const startedAt = Date.now();
const stats = { signed: 0, failed: 0, lastError: "" };

function json(res, code, obj) {
  const buf = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Content-Length": buf.length });
  res.end(buf);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error("请求体超过 16MB 上限"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function handleSign(payload) {
  const missing = ["wasm_path", "uid", "access", "model", "body"].filter((k) => !payload[k]);
  if (missing.length) throw new Error("缺少必要参数：" + missing.join(", "));
  const version = payload.version || FALLBACK_VERSION;
  const prepared = await prepareInfer({
    wasmPath: payload.wasm_path,
    cosyVersion: version,
    uid: payload.uid,
    name: payload.name || "",
    email: payload.email || "",
    accessToken: payload.access,
    machineId: payload.machine_id || "ofm-qwenwork",
    organizationId: payload.organization_id || "",
    dataPolicyAgreed: false,
    body: typeof payload.body === "string" ? payload.body : JSON.stringify(payload.body),
    modelKey: payload.model,
    endpoint: GATEWAY,
  });
  // 防御：签名组件若被换掉/降级，绝不允许把请求发到非预期地址
  let url;
  try {
    url = new URL(prepared.url, GATEWAY);
  } catch {
    throw new Error("签名组件返回了不可解析的推理地址");
  }
  if (url.origin !== GATEWAY || url.pathname !== INFER_PATH)
    throw new Error("签名组件返回了非预期的推理地址：" + url.origin + url.pathname);
  return { url: url.href, headers: prepared.headers, body: prepared.body };
}

const server = http.createServer(async (req, res) => {
  try {
    if (TOKEN && req.headers["qw-sign-token"] !== TOKEN) return json(res, 401, { ok: false, error: "bad token" });

    if (req.method === "GET" && req.url === "/health") {
      return json(res, 200, {
        ok: true,
        pid: process.pid,
        uptime_s: Math.round((Date.now() - startedAt) / 1000),
        node: process.version,
        signed: stats.signed,
        failed: stats.failed,
        last_error: stats.lastError,
        infer_path: INFER_PATH,
        platform: `${process.arch}_${process.platform}`,
        hostname: os.hostname(),
      });
    }
    if (req.method === "POST" && req.url === "/sign") {
      const raw = await readBody(req);
      let payload;
      try {
        payload = JSON.parse(raw);
      } catch {
        return json(res, 400, { ok: false, error: "请求体不是合法 JSON" });
      }
      try {
        const out = await handleSign(payload);
        stats.signed += 1;
        return json(res, 200, { ok: true, ...out });
      } catch (e) {
        stats.failed += 1;
        stats.lastError = String(e && e.message ? e.message : e).slice(0, 300);
        return json(res, 502, { ok: false, error: stats.lastError });
      }
    }
    return json(res, 404, { ok: false, error: "not found" });
  } catch (e) {
    stats.failed += 1;
    stats.lastError = String(e && e.message ? e.message : e).slice(0, 300);
    return json(res, 500, { ok: false, error: stats.lastError });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[qw_sign] listening on http://${HOST}:${PORT} (node ${process.version})`);
});

for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1500).unref();
  });
}
// 父进程（Python 后端）意外消失时自杀，避免成为孤儿常驻进程。
// 后端被任务管理器强杀时不会发信号，只能靠轮询父 pid 存活来兜底。
const PPID = process.ppid;
setInterval(() => {
  try {
    process.kill(PPID, 0);
  } catch {
    console.log("[qw_sign] parent gone, exiting");
    process.exit(0);
  }
}, 30000).unref();
// 父进程（Python 后端）意外消失时自杀，避免成为孤儿常驻进程
process.on("disconnect", () => process.exit(0));
