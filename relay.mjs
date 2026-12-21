import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT) || 8080;
const CODESPACE_NAME_RE = /^[a-z0-9-]{3,128}$/i;
const MAX_TUNNEL_BODY_BYTES = 4 * 1024 * 1024;
const TUNNEL_REQ_TIMEOUT_MS = 45_000;

const ALLOWED_HOSTS = [
  /^(?:[a-z0-9-]+\.)?openrouter\.ai$/i,
  /^(?:[a-z0-9-]+\.)?huggingface\.co$/i,
  /^(?:[a-z0-9-]+\.)?hf\.co$/i,
  /^(?:[a-z0-9-]+\.)*awswaf\.com$/i,
  /^(?:[a-z0-9-]+\.)?cloudfront\.net$/i,
  /^(?:[a-z0-9-]+\.)?workers\.dev$/i,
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

function isAllowedHost(host) {
  return typeof host === "string" && host.length > 0 && host.length <= 253 && ALLOWED_HOSTS.some((re) => re.test(host));
}

function hasValidBearer(req, url = null) {
  const m = (req.headers.authorization || "").match(/^Bearer +([A-Za-z0-9._~+/-]+=*)$/i);
  const t = m?.[1] || url?.searchParams?.get("token")?.trim();
  return Boolean(t && /^gh[oups]_/.test(t) && t.length > 4 && t.length <= 4096);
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

function attachWsFrameReader(socket, head, onMessage, onClose) {
  let buf = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
  let fragOpcode = 0;
  let fragChunks = [];

  const processFrames = () => {
    while (buf.length >= 2) {
      const fin = (buf[0] & 0x80) !== 0;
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
        onClose();
        return;
      }
      if (opcode === 0x09) {
        try { socket.write(encodeWsFrame(0x0a, payload)); } catch {}
        continue;
      }
      if (opcode === 0x0a) continue;

      if (opcode !== 0x00) {
        fragOpcode = opcode;
        fragChunks = [payload];
      } else {
        fragChunks.push(payload);
      }
      if (fin && fragChunks.length > 0) {
        const full = fragChunks.length === 1 ? fragChunks[0] : Buffer.concat(fragChunks);
        const op = fragOpcode;
        fragChunks = [];
        fragOpcode = 0;
        onMessage(op, full);
      }
    }
  };

  socket.on("data", (chunk) => {
    buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
    processFrames();
  });
  if (buf.length > 0) processFrames();
}

export function createRelayServer() {
  const agentTunnels = new Map();

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname === "/health" && req.method === "GET") {
      res.writeHead(200, {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"});
      res.end(JSON.stringify({status: "ok", service: "nexus-gcp-relay", activeAgents: agentTunnels.size}));
      return;
    }

    const csMatch = url.pathname.match(/^\/cs\/([a-z0-9-]{3,128})\/(status|agent|preview)(\/.*)?$/i);
    if (csMatch) {
      const codespace = csMatch[1];
      const kind = csMatch[2].toLowerCase();
      const subPath = csMatch[3] || "/";

      if (kind === "status" && req.method === "GET") {
        const conn = agentTunnels.get(codespace);
        const online = Boolean(conn && !conn.socket.destroyed);
        res.writeHead(200, {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"});
        res.end(JSON.stringify({online, codespace}));
        return;
      }

      if (kind === "agent" && !hasValidBearer(req)) {
        res.writeHead(401, {"Content-Type": "application/json; charset=utf-8"});
        res.end(JSON.stringify({error: "unauthorized"}));
        return;
      }
      if (kind === "preview" && req.method !== "GET" && req.method !== "HEAD") {
        res.writeHead(405, {"Content-Type": "application/json; charset=utf-8", Allow: "GET, HEAD"});
        res.end(JSON.stringify({error: "method_not_allowed"}));
        return;
      }

      const conn = agentTunnels.get(codespace);
      if (!conn || conn.socket.destroyed) {
        res.writeHead(503, {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"});
        res.end(JSON.stringify({error: "agent_offline", codespace}));
        return;
      }

      const bodyChunks = [];
      let totalSize = 0;
      if (req.method !== "GET" && req.method !== "HEAD") {
        for await (const chunk of req) {
          totalSize += chunk.length;
          if (totalSize > MAX_TUNNEL_BODY_BYTES) {
            res.writeHead(413, {"Content-Type": "application/json; charset=utf-8"});
            res.end(JSON.stringify({error: "payload_too_large"}));
            return;
          }
          bodyChunks.push(chunk);
        }
      }

      const fwdHeaders = {};
      for (const h of ["authorization", "content-type", "accept", "cache-control"]) {
        if (typeof req.headers[h] === "string") fwdHeaders[h] = req.headers[h];
      }

      const reqId = crypto.randomUUID();
      try {
        const result = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            conn.pending.delete(reqId);
            reject(new Error("tunnel_timeout"));
          }, TUNNEL_REQ_TIMEOUT_MS);
          conn.pending.set(reqId, {
            resolve: (val) => { clearTimeout(timer); resolve(val); },
            reject: (err) => { clearTimeout(timer); reject(err); },
          });
          conn.sendJson({
            type: "req",
            id: reqId,
            target: kind,
            method: req.method,
            path: `${subPath}${url.search}`,
            headers: fwdHeaders,
            bodyB64: bodyChunks.length > 0 ? Buffer.concat(bodyChunks).toString("base64") : "",
          });
        });

        const outHeaders = {"Cache-Control": "no-store"};
        if (result.headers && typeof result.headers === "object") {
          for (const [k, v] of Object.entries(result.headers)) {
            const lower = k.toLowerCase();
            if (["transfer-encoding", "connection", "content-length"].includes(lower)) continue;
            if (typeof v === "string") outHeaders[k] = v;
          }
        }
        const outBuf = result.bodyB64 ? Buffer.from(result.bodyB64, "base64") : Buffer.alloc(0);
        res.writeHead(Number(result.status) || 200, outHeaders);
        res.end(req.method === "HEAD" ? undefined : outBuf);
      } catch (err) {
        const isTimeout = err?.message === "tunnel_timeout";
        res.writeHead(isTimeout ? 504 : 502, {"Content-Type": "application/json; charset=utf-8"});
        res.end(JSON.stringify({error: isTimeout ? "tunnel_timeout" : "agent_tunnel_error"}));
      }
      return;
    }

    res.writeHead(404, {"Content-Type": "application/json; charset=utf-8"});
    res.end(JSON.stringify({error: "not_found"}));
  });

  server.on("upgrade", (req, socket, head) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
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

    if (url.pathname === "/agent-connect") {
      if (!hasValidBearer(req, url)) {
        socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }
      const codespace = (url.searchParams.get("codespace") || "").trim();
      if (!CODESPACE_NAME_RE.test(codespace)) {
        socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );

      const pending = new Map();
      const sendJson = (obj) => {
        if (!socket.destroyed) {
          socket.write(encodeWsFrame(0x01, Buffer.from(JSON.stringify(obj), "utf8")));
        }
      };
      const conn = {socket, pending, sendJson};
      const prev = agentTunnels.get(codespace);
      if (prev && prev !== conn) {
        try { prev.socket.destroy(); } catch {}
      }
      agentTunnels.set(codespace, conn);

      const pingTimer = setInterval(() => {
        if (!socket.destroyed) {
          try { socket.write(encodeWsFrame(0x09, Buffer.from("hb"))); } catch {}
        }
      }, 20_000);

      let closed = false;
      const cleanup = () => {
        if (closed) return;
        closed = true;
        clearInterval(pingTimer);
        if (agentTunnels.get(codespace) === conn) agentTunnels.delete(codespace);
        for (const p of pending.values()) p.reject(new Error("agent_disconnected"));
        pending.clear();
        try { socket.destroy(); } catch {}
      };

      attachWsFrameReader(
        socket,
        head,
        (opcode, payload) => {
          if (opcode !== 0x01) return;
          try {
            const msg = JSON.parse(payload.toString("utf8"));
            if (msg?.type === "res" && typeof msg.id === "string") {
              const entry = pending.get(msg.id);
              if (entry) {
                pending.delete(msg.id);
                entry.resolve(msg);
              }
            }
          } catch {
            // ignore malformed frame
          }
        },
        cleanup,
      );
      socket.on("close", cleanup);
      socket.on("error", cleanup);
      return;
    }

    if (url.pathname !== "/ws-tunnel") {
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    if (!hasValidBearer(req)) {
      socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const host = (url.searchParams.get("host") || "").trim();
    const port = Number(url.searchParams.get("port") || "443");
    if (!isAllowedHost(host) || port !== 443) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    const remote = net.connect({host, port});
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
      attachWsFrameReader(
        socket,
        head,
        (opcode, payload) => {
          if ((opcode === 0x02 || opcode === 0x01) && payload.length > 0 && !remote.destroyed) {
            remote.write(payload);
          }
        },
        cleanup,
      );
      remote.on("data", (chunk) => {
        if (!socket.destroyed) socket.write(encodeWsFrame(0x02, chunk));
      });
      remote.on("close", cleanup);
      socket.on("close", cleanup);
      socket.on("error", cleanup);
    });
  });

  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const server = createRelayServer();
  server.listen(PORT, "0.0.0.0", () => {
    console.log(`nexus-gcp-relay listening on 0.0.0.0:${PORT}`);
  });
}
