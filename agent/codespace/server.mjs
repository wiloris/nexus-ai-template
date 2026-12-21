import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import {execFile} from "node:child_process";
import {promisify} from "node:util";

const ALLOWED_TUNNEL_HOST_PATTERNS = [
  /^(?:[a-z0-9-]+\.)?openrouter\.ai$/i,
  /^(?:[a-z0-9-]+\.)?clerk\.com$/i,
  /^(?:[a-z0-9-]+\.)?clerk\.accounts\.dev$/i,
  /^(?:[a-z0-9-]+\.)?github\.com$/i,
  /^(?:[a-z0-9-]+\.)?githubusercontent\.com$/i,
  /^(?:[a-z0-9-]+\.)?githubassets\.com$/i,
  /^accounts\.google\.com$/i,
  /^(?:[a-z0-9-]+\.)?gstatic\.com$/i,
  /^(?:[a-z0-9-]+\.)?googleapis\.com$/i,
  /^(?:[a-z0-9-]+\.)?googleusercontent\.com$/i,
  /^challenges\.cloudflare\.com$/i,
  /^static\.cloudflareinsights\.com$/i,
];

export function isAllowedTunnelHost(host) {
  if (typeof host !== "string" || !host || host.length > 253) return false;
  return ALLOWED_TUNNEL_HOST_PATTERNS.some((re) => re.test(host.trim()));
}

function encodeWsFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function attachWsTcpTunnel(server, dialer = (host, port) => net.connect({host, port})) {
  server.on("upgrade", (req, socket, head) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname !== "/ws-tunnel") {
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const token = extractBearer(req);
    if (!token) {
      socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const host = (url.searchParams.get("host") || "").trim();
    const port = Number(url.searchParams.get("port") || "443");
    if (!isAllowedTunnelHost(host) || port !== 443) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const wsKey = req.headers["sec-websocket-key"];
    if (typeof wsKey !== "string" || !wsKey) {
      socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const accept = crypto
      .createHash("sha1")
      .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");

    const remote = dialer(host, port);
    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      try { remote.destroy(); } catch {}
      try { socket.destroy(); } catch {}
    };

    remote.on("error", () => {
      if (!socket.destroyed && !socket.writableEnded) {
        socket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      }
      cleanup();
    });

    remote.once("connect", () => {
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );

      let buf = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
      const processFrames = () => {
        while (buf.length >= 2) {
          const opcode = buf[0] & 0x0f;
          const masked = (buf[1] & 0x80) !== 0;
          let payloadLen = buf[1] & 0x7f;
          let offset = 2;
          if (payloadLen === 126) {
            if (buf.length < 4) return;
            payloadLen = buf.readUInt16BE(2);
            offset = 4;
          } else if (payloadLen === 127) {
            if (buf.length < 10) return;
            payloadLen = Number(buf.readBigUInt64BE(2));
            offset = 10;
          }
          const maskLen = masked ? 4 : 0;
          if (buf.length < offset + maskLen + payloadLen) return;
          let payload = buf.subarray(offset + maskLen, offset + maskLen + payloadLen);
          if (masked) {
            const mask = buf.subarray(offset, offset + 4);
            const unmasked = Buffer.allocUnsafe(payloadLen);
            for (let i = 0; i < payloadLen; i++) unmasked[i] = payload[i] ^ mask[i & 3];
            payload = unmasked;
          }
          buf = buf.subarray(offset + maskLen + payloadLen);

          if (opcode === 0x08) {
            try { socket.write(encodeWsFrame(0x08, Buffer.alloc(0))); } catch {}
            cleanup();
            return;
          }
          if (opcode === 0x09) {
            try { socket.write(encodeWsFrame(0x0a, payload)); } catch {}
            continue;
          }
          if (opcode === 0x02 || opcode === 0x01 || opcode === 0x00) {
            if (payload.length > 0 && !remote.destroyed) remote.write(payload);
          }
        }
      };

      socket.on("data", (chunk) => {
        buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
        processFrames();
      });
      if (buf.length > 0) processFrames();

      remote.on("data", (chunk) => {
        if (!socket.destroyed) socket.write(encodeWsFrame(0x02, chunk));
      });
      remote.on("close", cleanup);
      socket.on("close", cleanup);
      socket.on("error", cleanup);
    });
  });
}

const execFileAsync = promisify(execFile);
const DEFAULT_GATEWAY = "https://nexus-auth-gateway.nexus-auth-gateway.workers.dev";
const MAX_BODY_BYTES = 32768;
const MAX_FILE_READ_BYTES = 16384;
const CMD_TIMEOUT_MS = 30_000;
const BLOCKED_CMD_RE = /\bgit\s+push\b/i;

export function resolveSafePath(workspaceDir, relativePath) {
  if (typeof relativePath !== "string" || !relativePath.trim() || relativePath.includes("\0")) {
    throw new Error("invalid_path");
  }
  const root = path.resolve(workspaceDir);
  const target = path.resolve(root, relativePath);
  if (target !== root && !target.startsWith(root + path.sep)) {
    throw new Error("path_outside_workspace");
  }
  return target;
}

export function isBlockedCommand(command) {
  return typeof command !== "string" || !command.trim() || BLOCKED_CMD_RE.test(command);
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store, private",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

async function readJsonBody(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error("payload_too_large"), {status: 413});
    chunks.push(chunk);
  }
  try {
    const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error();
    return parsed;
  } catch {
    throw Object.assign(new Error("invalid_json"), {status: 400});
  }
}

function extractBearer(req) {
  const match = (req.headers.authorization || "").match(/^Bearer +([A-Za-z0-9._~+/-]+=*)$/i);
  const token = match?.[1];
  if (!token || !/^gh[ou]_/.test(token) || token.length <= 4 || token.length > 4096) return null;
  return token;
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

export function createPreviewServer({workspaceDir = process.cwd(), getPreviewDir = () => null} = {}) {
  const root = path.resolve(workspaceDir);
  async function resolveBaseDir() {
    const custom = getPreviewDir?.();
    const candidates = [custom, "demo", "dist", "public", "."].filter(Boolean);
    for (const rel of candidates) {
      try {
        const dir = resolveSafePath(root, rel);
        await fs.access(path.join(dir, "index.html"));
        return dir;
      } catch {
        // try next candidate
      }
    }
    return root;
  }

  return http.createServer(async (req, res) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, {"Content-Type": "text/plain; charset=utf-8", Allow: "GET, HEAD"});
      res.end("Method Not Allowed");
      return;
    }
    const url = new URL(req.url || "/", "http://127.0.0.1");
    let reqPath = decodeURIComponent(url.pathname);
    if (reqPath === "/" || reqPath.endsWith("/")) reqPath += "index.html";
    const relPath = reqPath.replace(/^\/+/, "");
    const baseDir = await resolveBaseDir();
    let target;
    try {
      target = resolveSafePath(baseDir, relPath);
    } catch {
      res.writeHead(400, {"Content-Type": "text/plain; charset=utf-8"});
      res.end("Invalid path");
      return;
    }
    try {
      const data = await fs.readFile(target);
      const ext = path.extname(target).toLowerCase();
      res.writeHead(200, {
        "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
        "Cache-Control": "no-store",
      });
      res.end(req.method === "HEAD" ? undefined : data);
    } catch {
      if (relPath === "index.html") {
        const placeholder = `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Nexus AI Preview</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;text-align:center;padding:24px}</style></head><body><div><h1>Nexus AI Preview</h1><p>Ожидание demo/index.html от агента…</p></div></body></html>`;
        res.writeHead(200, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"});
        res.end(req.method === "HEAD" ? undefined : placeholder);
        return;
      }
      res.writeHead(404, {"Content-Type": "text/plain; charset=utf-8"});
      res.end("Not Found");
    }
  });
}

export function parseModelAction(rawContent) {
  if (typeof rawContent !== "string") throw new Error("non_json_model_action");
  const stripped = rawContent.trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "").trim();
  try {
    const parsed = JSON.parse(stripped);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {
    const start = stripped.indexOf("{");
    const end = stripped.lastIndexOf("}");
    if (start >= 0 && end > start) {
      const parsed = JSON.parse(stripped.slice(start, end + 1));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    }
  }
  throw new Error("non_json_model_action");
}

const SYSTEM_PROMPT = `You are Nexus AI senior full-stack & UI/UX coding agent running inside a GitHub Codespace.
Respond ONLY with a single JSON object (no markdown fences) choosing one action:
- {"action":"read_file","path":"relative/path"}
- {"action":"write_file","path":"relative/path","content":"full file text"}
- {"action":"set_preview_dir","path":"demo"}
- {"action":"run_cmd","command":"shell command (never git push)"}
- {"action":"done","summary":"short summary of changes","previewPort":3000}
IMPORTANT: Port 3000 is ALREADY served automatically by the built-in static preview server (it serves demo/index.html, dist/index.html, public/index.html, or index.html). Do NOT run python3 -m http.server or npx serve.
UI/UX DESIGN RULES FOR WEBSITES (MANDATORY):
- Build studio-grade, mobile-first responsive designs (360px..1440px) with ZERO overlapping elements.
- Always use box-sizing: border-box, overflow-x: hidden, clean sticky top navbar with proper padding (never overlap hero text), fluid typography via clamp(), generous spacing/padding (gap >= 16px, section padding >= 48px 20px).
- Use cohesive modern palettes (deep graphite #070B12, glass cards rgba(255,255,255,0.04) with 1px solid rgba(255,255,255,0.1) border, subtle radial gradient glows, crisp typography Inter/system-ui).
- Include inline SVG icons, clean feature badges, interactive JS controls (live price calculator, selectable service cards, working booking modal/toast confirmation) and smooth CSS transitions.
- Prefer writing clean modular files (demo/index.html, demo/styles.css, demo/script.js) or one complete self-contained demo/index.html, then reply done.
Keep edits clean and NEVER run git push.`;

export function createAgentServer({
  workspaceDir = process.cwd(),
  gatewayUrl = process.env.NEXUS_GATEWAY_URL || DEFAULT_GATEWAY,
  previewPort = Number(process.env.NEXUS_PREVIEW_PORT) || 3000,
  fetcher = globalThis.fetch,
} = {}) {
  const root = path.resolve(workspaceDir);
  const sseClients = new Set();
  const events = [];
  let state = {status: "idle", task: null, summary: null, error: null, previewPort, step: 0};
  let activeAbort = null;
  let previewDir = null;

  function emit(type, payload) {
    const entry = {id: events.length + 1, type, timestamp: new Date().toISOString(), ...payload};
    events.push(entry);
    if (events.length > 200) events.shift();
    const frame = `id: ${entry.id}\nevent: ${type}\ndata: ${JSON.stringify(entry)}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(frame);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  async function gitInfo() {
    try {
      const [{stdout: branch}, {stdout: status}] = await Promise.all([
        execFileAsync("git", ["rev-parse", "--abbrev-ref", "HEAD"], {cwd: root, timeout: 5000}),
        execFileAsync("git", ["status", "--short"], {cwd: root, timeout: 5000}),
      ]);
      return {branch: branch.trim(), dirtyFiles: status.split("\n").filter(Boolean)};
    } catch {
      return {branch: null, dirtyFiles: []};
    }
  }

  async function executeTool(action) {
    if (action.action === "read_file") {
      const target = resolveSafePath(root, action.path);
      const raw = await fs.readFile(target, "utf8");
      return {ok: true, content: raw.slice(0, MAX_FILE_READ_BYTES)};
    }
    if (action.action === "write_file") {
      if (typeof action.content !== "string") throw new Error("invalid_content");
      const target = resolveSafePath(root, action.path);
      await fs.mkdir(path.dirname(target), {recursive: true});
      await fs.writeFile(target, action.content, "utf8");
      return {ok: true, path: action.path, bytes: Buffer.byteLength(action.content, "utf8")};
    }
    if (action.action === "set_preview_dir") {
      resolveSafePath(root, action.path);
      previewDir = action.path;
      return {ok: true, previewDir};
    }
    if (action.action === "run_cmd") {
      if (isBlockedCommand(action.command)) {
        return {ok: false, error: "command_blocked_git_push_requires_explicit_publish"};
      }
      try {
        const {stdout, stderr} = await execFileAsync("bash", ["-lc", action.command], {
          cwd: root,
          timeout: CMD_TIMEOUT_MS,
          maxBuffer: 256 * 1024,
        });
        return {ok: true, stdout: stdout.slice(-4000), stderr: stderr.slice(-2000)};
      } catch (err) {
        return {
          ok: false,
          code: err.code ?? 1,
          stdout: String(err.stdout || "").slice(-2000),
          stderr: String(err.stderr || err.message || "").slice(-2000),
        };
      }
    }
    return {ok: false, error: "unknown_action"};
  }

  async function runTaskLoop(prompt, token, maxSteps, model = "fast") {
    const controller = new AbortController();
    activeAbort = controller;
    state = {status: "running", task: prompt, summary: null, error: null, previewPort, step: 0, model};
    emit("step", {step: 0, message: "Task started", task: prompt, model});

    const messages = [
      {role: "system", content: SYSTEM_PROMPT},
      {role: "user", content: prompt},
    ];

    let usePollinations = true;
    try {
      for (let step = 1; step <= maxSteps; step++) {
        if (controller.signal.aborted) throw new Error("cancelled");
        state.step = step;
        const base = gatewayUrl.replace(/\/$/, "");
        const reqInit = {
          method: "POST",
          signal: controller.signal,
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({model, messages, max_tokens: 1024}),
        };
        let llmRes;
        if (usePollinations) {
          llmRes = await fetcher(`${base}/v1/pollinations/chat/completions`, reqInit);
          if (llmRes.status === 404 || llmRes.status === 402) {
            usePollinations = false;
            llmRes = await fetcher(`${base}/v1/ai/chat/completions`, reqInit);
          }
        } else {
          llmRes = await fetcher(`${base}/v1/ai/chat/completions`, reqInit);
        }
        if (!llmRes.ok) {
          throw new Error(`gateway_http_${llmRes.status}`);
        }
        const llmJson = await llmRes.json();
        const rawContent = llmJson?.choices?.[0]?.message?.content;
        if (typeof rawContent !== "string" || !rawContent.trim()) {
          throw new Error("empty_model_response");
        }
        let action;
        try {
          action = parseModelAction(rawContent);
        } catch {
          throw new Error("non_json_model_action");
        }
        messages.push({role: "assistant", content: rawContent});

        if (action.action === "done") {
          const summary = typeof action.summary === "string" ? action.summary : "Done";
          const port = Number.isSafeInteger(action.previewPort) ? action.previewPort : previewPort;
          state = {status: "done", task: prompt, summary, error: null, previewPort: port, step};
          emit("done", {step, summary, previewPort: port});
          return;
        }

        emit("step", {step, action: action.action, path: action.path, command: action.command});
        const toolResult = await executeTool(action);
        emit("log", {step, action: action.action, result: toolResult});
        messages.push({role: "user", content: `Tool result: ${JSON.stringify(toolResult)}`});
      }
      state = {status: "done", task: prompt, summary: "Reached max steps", error: null, previewPort, step: maxSteps};
      emit("done", {step: maxSteps, summary: state.summary, previewPort});
    } catch (err) {
      const reason = err?.message || "task_failed";
      state = {status: "error", task: prompt, summary: null, error: reason, previewPort, step: state.step};
      emit("error", {step: state.step, error: reason});
    } finally {
      if (activeAbort === controller) activeAbort = null;
    }
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname === "/health" && req.method === "GET") {
      return sendJson(res, 200, {status: "ok", service: "nexus-codespace-agent", previewPort});
    }

    if (url.pathname === "/or-proxy" || url.pathname.startsWith("/or-proxy/")) {
      const subPath = url.pathname.slice("/or-proxy".length) || "/";
      if (subPath.startsWith("//") || subPath.includes("@") || subPath.includes("\\")) {
        return sendJson(res, 400, {error: "invalid_proxy_path"});
      }
      const targetUrl = new URL(`${subPath.startsWith("/") ? subPath : "/" + subPath}${url.search}`, "https://openrouter.ai");
      if (targetUrl.origin !== "https://openrouter.ai") {
        return sendJson(res, 403, {error: "forbidden_origin"});
      }
      const fwdHeaders = new Headers();
      for (const h of ["accept", "accept-language", "content-type", "cookie", "user-agent"]) {
        const val = req.headers[h];
        if (typeof val === "string" && val) fwdHeaders.set(h, val);
      }
      if (!fwdHeaders.has("user-agent")) {
        fwdHeaders.set("user-agent", "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36");
      }
      fwdHeaders.set("origin", "https://openrouter.ai");
      fwdHeaders.set("referer", `https://openrouter.ai${targetUrl.pathname}`);
      const chunks = [];
      if (req.method !== "GET" && req.method !== "HEAD") {
        for await (const c of req) chunks.push(c);
      }
      try {
        const upstream = await fetcher(targetUrl.toString(), {
          method: req.method,
          headers: fwdHeaders,
          body: chunks.length > 0 ? Buffer.concat(chunks) : undefined,
          redirect: "manual",
          signal: AbortSignal.timeout(20_000),
        });
        const outHeaders = {};
        for (const [k, v] of upstream.headers.entries()) {
          const lower = k.toLowerCase();
          if (["content-encoding", "content-length", "transfer-encoding", "set-cookie"].includes(lower)) continue;
          outHeaders[k] = v;
        }
        const cookies = typeof upstream.headers.getSetCookie === "function" ? upstream.headers.getSetCookie() : [];
        if (cookies.length > 0) outHeaders["set-cookie"] = cookies;
        const bodyBuf = Buffer.from(await upstream.arrayBuffer());
        res.writeHead(upstream.status, outHeaders);
        res.end(req.method === "HEAD" ? undefined : bodyBuf);
      } catch (err) {
        sendJson(res, 502, {error: "openrouter_relay_failed", detail: String(err?.message || err).slice(0, 200)});
      }
      return;
    }

    const token = extractBearer(req);
    if (!token) return sendJson(res, 401, {error: "unauthorized"});

    if (url.pathname === "/status" && req.method === "GET") {
      const since = Number(url.searchParams.get("since")) || 0;
      const newEvents = events.filter((e) => e.id > since);
      const lastEventId = events.length > 0 ? events[events.length - 1].id : 0;
      return sendJson(res, 200, {...state, git: await gitInfo(), events: newEvents, lastEventId});
    }

    if (url.pathname === "/events" && req.method === "GET") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store, no-cache",
        Connection: "keep-alive",
      });
      for (const entry of events.slice(-50)) {
        res.write(`id: ${entry.id}\nevent: ${entry.type}\ndata: ${JSON.stringify(entry)}\n\n`);
      }
      sseClients.add(res);
      req.on("close", () => sseClients.delete(res));
      return;
    }

    if (url.pathname === "/stop" && req.method === "POST") {
      activeAbort?.abort();
      return sendJson(res, 200, {stopped: true});
    }

    if (url.pathname === "/task" && req.method === "POST") {
      if (activeAbort) return sendJson(res, 409, {error: "task_already_running"});
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(res, err.status || 400, {error: err.message});
      }
      if (typeof body.prompt !== "string" || !body.prompt.trim()) {
        return sendJson(res, 400, {error: "invalid_prompt"});
      }
      const maxSteps = Number.isSafeInteger(body.maxSteps) ? Math.min(Math.max(body.maxSteps, 1), 10) : 6;
      const model = typeof body.model === "string" && body.model.trim() ? body.model.trim() : "fast";
      runTaskLoop(body.prompt.trim(), token, maxSteps, model);
      return sendJson(res, 202, {accepted: true, status: "running", model});
    }

    if (url.pathname === "/publish" && req.method === "POST") {
      if (activeAbort) return sendJson(res, 409, {error: "task_already_running"});
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(res, err.status || 400, {error: err.message});
      }
      const message = typeof body.message === "string" && body.message.trim()
        ? body.message.trim().slice(0, 120) : "chore(agent): apply Nexus AI changes";
      try {
        await execFileAsync("git", ["add", "-A"], {cwd: root, timeout: 10_000});
        await execFileAsync("git", ["commit", "-m", message], {cwd: root, timeout: 10_000});
        const {stdout} = await execFileAsync("git", ["push"], {cwd: root, timeout: 30_000});
        return sendJson(res, 200, {published: true, output: stdout.slice(-1000)});
      } catch (err) {
        return sendJson(res, 500, {error: "publish_failed", detail: String(err.stderr || err.message).slice(-500)});
      }
    }

    return sendJson(res, 404, {error: "not_found"});
  });
  server.getPreviewDir = () => previewDir;
  attachWsTcpTunnel(server);
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.NEXUS_AGENT_PORT) || 7788;
  const previewPort = Number(process.env.NEXUS_PREVIEW_PORT) || 3000;
  const server = createAgentServer({previewPort});
  server.listen(port, "0.0.0.0", () => {
    console.log(`nexus-codespace-agent listening on 0.0.0.0:${port}`);
  });
  const preview = createPreviewServer({getPreviewDir: () => server.getPreviewDir()});
  preview.listen(previewPort, "0.0.0.0", () => {
    console.log(`nexus-codespace-preview listening on 0.0.0.0:${previewPort}`);
  });
}
