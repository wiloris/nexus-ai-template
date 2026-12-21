import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT) || 80;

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

function hasValidBearer(req) {
  const m = (req.headers.authorization || "").match(/^Bearer +([A-Za-z0-9._~+/-]+=*)$/i);
  const t = m?.[1];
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

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1");
  if (url.pathname === "/health" && req.method === "GET") {
    res.writeHead(200, {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"});
    res.end(JSON.stringify({status: "ok", service: "nexus-gcp-relay"}));
    return;
  }
  res.writeHead(404, {"Content-Type": "application/json; charset=utf-8"});
  res.end(JSON.stringify({error: "not_found"}));
});

server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url || "/", "http://127.0.0.1");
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
        if ((opcode === 0x02 || opcode === 0x01 || opcode === 0x00) && payload.length > 0 && !remote.destroyed) {
          remote.write(payload);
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

server.listen(PORT, "0.0.0.0", () => {
  console.log(`nexus-gcp-relay listening on 0.0.0.0:${PORT}`);
});
