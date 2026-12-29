import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import {execFile} from "node:child_process";
import {promisify} from "node:util";

const exec = promisify(execFile);
export const DOCKER_IMAGE = "node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e";
const DOCKER = "docker";
const DOCKER_SOCKET = "unix:///var/run/docker.sock";
const NAME_RE = /^nexus-(?:task|probe)-[a-f0-9]{24}$/;
const fixedCliEnv = () => ({PATH: "/usr/local/bin:/usr/bin:/bin", HOME: "/tmp", DOCKER_CONFIG: "/tmp/nexus-docker-sterile-config", LANG: "C.UTF-8"});
const within = (parent, child) => child === parent || child.startsWith(parent + path.sep);
const absolute = (value) => {
  if (typeof value !== "string" || !path.isAbsolute(value) || /[,\r\n\0]/.test(value)) throw new Error("invalid_docker_mount_path");
  return path.resolve(value);
};

export async function assertDockerLayout({workspaceDir, controllerStateDir, controllerCodeDir}) {
  if (!controllerStateDir) throw new Error("docker_controller_state_dir_required");
  const project = await fs.realpath(absolute(workspaceDir));
  const code = await fs.realpath(absolute(controllerCodeDir));
  // Check before creating the state directory and again after resolving symlinks.
  const statePath = absolute(controllerStateDir);
  if (within(project, statePath) || within(statePath, project) || (within(project, code) || within(code, project))) throw new Error("unsafe_docker_workspace_layout");
  // Refuse a pre-existing symlink instead of chmod'ing or writing to its target.
  try {
    const st = await fs.lstat(statePath);
    if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== process.getuid?.()) throw new Error("unsafe_docker_controller_state");
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
    await fs.mkdir(statePath, {recursive:true, mode:0o700});
  }
  const state = await fs.realpath(statePath);
  if (within(project, state) || within(state, project) || (within(project, code) || within(code, project))) throw new Error("unsafe_docker_workspace_layout");
  await fs.chmod(state, 0o700);
  return {project, state, code};
}

function baseArgs({name, uid, gid, memory = "768m", cpus = "1"}) {
  if (!NAME_RE.test(name) || !Number.isSafeInteger(uid) || uid <= 0 ||
    !Number.isSafeInteger(gid) || gid < 0) throw new Error("invalid_docker_sandbox_identity");
  return ["--host", DOCKER_SOCKET, "run", "--rm", "--name", name,
    "--init", "--pull", "never", "--network", "none", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges:true", "--user", `${uid}:${gid}`,
    "--read-only", "--pids-limit", "128", "--memory", memory, "--cpus", cpus,
    "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m"];
}
const bind = (source, target, ro = false) => [
  "--mount", `type=bind,source=${absolute(source)},target=${absolute(target)}${ro ? ",readonly" : ""}`,
];

export function buildDockerOpenCodeSpawnSpec({name, projectRoot, executable, bridge, taskDir, dataDir, shimDir, envFile, uid, gid, managedConfig=null, engineVersion="2.6.7"}) {
  const project = absolute(projectRoot);
  const mounts = [executable, bridge, taskDir, dataDir, shimDir, envFile].map(absolute);
  if (mounts.some(p => within(project, p) || within(p, project))) throw new Error("docker_mount_overlaps_project");
  const [bin, bridgeFile, task, data, shim, file] = mounts;
  if(engineVersion!=="1.19.6"&&engineVersion!=="2.6.7")throw Error("unknown_opencode_engine");
  if(engineVersion==="2.6.7"&&(!managedConfig||[project,task,data,shim].some(dir=>within(dir,absolute(managedConfig))||within(absolute(managedConfig),dir))))throw Error("v2_managed_config_must_be_separate_readonly");
  return {
    command: DOCKER,
    args: [
      ...baseArgs({name, uid, gid}),
      ...bind(project, project),
      ...bind(bin, "/usr/local/bin/opencode", true),
      ...bind(bridgeFile, "/bridge.mjs", true),
      ...bind(task, "/task"),
      ...(managedConfig?bind(managedConfig,"/etc/opencode/opencode.json",true):[]),
      ...bind(data, "/state"),
      ...bind(shim, "/policy", true),
      "--env-file", file, "--workdir", project, DOCKER_IMAGE,
      "node", "/bridge.mjs", "/usr/local/bin/opencode", "serve", "--hostname", "127.0.0.1",
      "--port", "18792", ...(engineVersion==="2.6.7"?["--log-level","warn"]:["--pure","--log-level","WARN"]),
    ],
    cwd: project,
    env: fixedCliEnv(),
    sandboxMode: "docker",
    containerName: name,
  };
}

export function dockerContainerName(kind = "task") {
  return `nexus-${kind}-${crypto.randomBytes(12).toString("hex")}`;
}
export async function removeDockerContainer(name, execImpl = exec) {
  if (!NAME_RE.test(name)) throw new Error("invalid_docker_container_name");
  try { await execImpl(DOCKER, ["--host", DOCKER_SOCKET, "rm", "-f", name], {env:fixedCliEnv(), timeout:10000}); }
  catch { /* --rm may already have removed this exact ephemeral container */ }
}

// Bounded kernel/container capability probe. No internet, no model, no user data.
// Must execute within the exact runtime image and restrictive options, not merely docker info.
export async function probeDockerSandbox({workspaceDir, controllerStateDir, controllerCodeDir, execImpl = exec,
  uid = process.getuid?.(), gid = process.getgid?.()} = {}) {
  const name = dockerContainerName("probe");
  let temp;
  try {
    await assertDockerLayout({workspaceDir, controllerStateDir, controllerCodeDir});
    temp = await fs.mkdtemp("/tmp/nexus-docker-probe-");
    await fs.mkdir(path.join(temp, "workspace"));
    await fs.writeFile(path.join(temp, "outside"), "outside");
    const script = [
      "const fs=require('node:fs');",
      "const assert=require('node:assert/strict');",
      "assert.notEqual(process.getuid(),0);",
      "assert(!fs.existsSync('/var/run/docker.sock')&&!fs.existsSync('/run/docker.sock'));",
      "assert(!fs.existsSync(process.env.TEST_OUTSIDE));",
      "assert(!Object.keys(process.env).some(k=>/^(GITHUB_TOKEN|GH_TOKEN|CODESPACES|MODELSCOPE_API_KEY|NEXUS_.*TOKEN)$/.test(k)));",
      "const status=fs.readFileSync('/proc/self/status','utf8');",
      "assert(/^CapEff:\\s+0+$/m.test(status)&&/^NoNewPrivs:\\s+1$/m.test(status));",
      "assert.equal(fs.readFileSync('/proc/net/route','utf8').trim().split('\\n').length,1);",
      "assert.throws(()=>fs.writeFileSync('/outside','x'));",
      "fs.writeFileSync('/workspace/result','63');",
    ].join("");
    await execImpl(DOCKER, [...baseArgs({name,uid,gid,memory:"128m",cpus:".5"}),
      ...bind(path.join(temp,"workspace"),"/workspace"),
      "--env", `TEST_OUTSIDE=${path.join(temp,"outside")}`,
      "--workdir","/workspace", DOCKER_IMAGE, "node","-e",script],
      {env:fixedCliEnv(),timeout:10000,maxBuffer:16384});
    if (await fs.readFile(path.join(temp,"workspace/result"),"utf8") !== "63") throw new Error("docker_probe_result_mismatch");
    return {available:true,mode:"docker",reason:"ok",boundaryVersion:1,liveCodespacesVerified:false};
  } catch {
    return {available:false,mode:"none",reason:"docker_isolation_probe_failed",liveCodespacesVerified:false};
  } finally {
    await removeDockerContainer(name,execImpl);
    if(temp) await fs.rm(temp,{recursive:true,force:true}).catch(()=>{});
  }
}
