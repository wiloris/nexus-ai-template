#!/usr/bin/env node
/**
 * In-sandbox loopback <-> UNIX domain socket IPC bridge for `--unshare-net` OpenCode isolation.
 *
 * Runs INSIDE the bwrap private network namespace (`--unshare-net`) where ZERO host interfaces
 * and ZERO host loopback services exist:
 * 1. Brings up the private namespace loopback (`lo`) via `ip link set lo up` if needed.
 * 2. Exposes an in-namespace `127.0.0.1:<llmPort>` TCP listener forwarding exclusively to the
 *    host-mounted task-scoped LLM proxy UNIX socket (`NEXUS_IPC_LLM_SOCK`).
 * 3. Spawns `opencode serve --hostname 127.0.0.1 --port <ocPort> --pure --log-level WARN`.
 * 4. Exposes a UNIX domain socket (`NEXUS_IPC_OC_SOCK`, mode 0600) forwarding exclusively to
 *    the in-namespace `127.0.0.1:<ocPort>` OpenCode server so the host agent communicates with
 *    OpenCode via UDS without ever sharing the host network namespace.
 */
import net from "node:net";
import fs from "node:fs";
import {execFileSync, spawn} from "node:child_process";

const llmSockPath = process.env.NEXUS_IPC_LLM_SOCK || "";
const ocSockPath = process.env.NEXUS_IPC_OC_SOCK || "";
const llmLocalPort = Number(process.env.NEXUS_IPC_LLM_PORT || 0);
const ocLocalPort = Number(process.env.NEXUS_IPC_OC_PORT || 0);
const targetBin = process.argv[2] || "";
const targetArgs = process.argv.slice(3);

if (!llmSockPath || !ocSockPath || !llmLocalPort || !ocLocalPort || !targetBin) {
  process.stderr.write("ipc_bridge_invalid_args\n");
  process.exit(2);
}

// 1. Inside a fresh `--unshare-net` namespace, loopback starts DOWN. Bring up private `lo` only.
for (const ipBin of ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "ip"]) {
  try {
    execFileSync(ipBin, ["link", "set", "lo", "up"], {stdio: "ignore", timeout: 2000});
    break;
  } catch {
    // Try next path or continue if lo is already UP
  }
}

// 2. Forward private in-namespace 127.0.0.1:<llmLocalPort> -> host task-scoped UDS llmSockPath
const llmForwarder = net.createServer((clientSock) => {
  const upstream = net.createConnection({path: llmSockPath});
  clientSock.pipe(upstream);
  upstream.pipe(clientSock);
  const closeBoth = () => {
    clientSock.destroy();
    upstream.destroy();
  };
  clientSock.on("error", closeBoth);
  upstream.on("error", closeBoth);
});

// 3. Forward host UDS ocSockPath -> private in-namespace 127.0.0.1:<ocLocalPort>
try { fs.unlinkSync(ocSockPath); } catch {}
const ocForwarder = net.createServer((hostSock) => {
  const target = net.createConnection({host: "127.0.0.1", port: ocLocalPort});
  hostSock.pipe(target);
  target.pipe(hostSock);
  const closeBoth = () => {
    hostSock.destroy();
    target.destroy();
  };
  hostSock.on("error", closeBoth);
  target.on("error", closeBoth);
});

let child = null;
function shutdown(code = 0) {
  try { llmForwarder.close(); } catch {}
  try { ocForwarder.close(); } catch {}
  try { fs.unlinkSync(ocSockPath); } catch {}
  if (child && child.exitCode === null && !child.killed) {
    try { child.kill("SIGTERM"); } catch {}
    setTimeout(() => {
      try { if (child && child.exitCode === null) child.kill("SIGKILL"); } catch {}
      process.exit(code);
    }, 200).unref();
    return;
  }
  process.exit(code);
}

process.on("SIGTERM", () => shutdown(0));
process.on("SIGINT", () => shutdown(0));

llmForwarder.listen(llmLocalPort, "127.0.0.1", () => {
  ocForwarder.listen(ocSockPath, () => {
    try { fs.chmodSync(ocSockPath, 0o600); } catch {}
    const cleanEnv = {...process.env};
    delete cleanEnv.NEXUS_IPC_LLM_SOCK;
    delete cleanEnv.NEXUS_IPC_OC_SOCK;
    delete cleanEnv.NEXUS_IPC_LLM_PORT;
    delete cleanEnv.NEXUS_IPC_OC_PORT;
    child = spawn(targetBin, targetArgs, {
      cwd: process.cwd(),
      env: cleanEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout?.pipe(process.stdout);
    child.stderr?.pipe(process.stderr);
    child.on("error", (err) => {
      process.stderr.write(`ipc_bridge_spawn_error:${err.message}\n`);
      shutdown(1);
    });
    child.on("exit", (code, signal) => {
      shutdown(code ?? (signal ? 1 : 0));
    });
  });
});

llmForwarder.on("error", (err) => {
  process.stderr.write(`ipc_bridge_llm_listen_error:${err.message}\n`);
  shutdown(1);
});
ocForwarder.on("error", (err) => {
  process.stderr.write(`ipc_bridge_oc_listen_error:${err.message}\n`);
  shutdown(1);
});
