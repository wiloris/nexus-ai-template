// Shared by the Worker and Node. Fixed Web Crypto Ed25519, separate domains for
// each protocol message. No key, algorithm or verification URL from a peer.
const utf8 = new TextEncoder();
const decode = new TextDecoder("utf-8", {fatal: true});
export const nowSeconds = () => Math.floor(Date.now() / 1000);
export const validId = s => typeof s === "string" && /^[A-Za-z0-9_-]{1,100}$/.test(s);
export const numeric = n => Number.isSafeInteger(n) && n > 0;
export const hexDigest = s => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
export const exact = (obj, keys) => obj !== null && typeof obj === "object" && !Array.isArray(obj) &&
  Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj, k));

export class V3Error extends Error {
  constructor(status, code) { super(code); this.status = status; }
}
export function requireV3(ok, status = 400, code = "invalid_v3_request") {
  if (!ok) throw new V3Error(status, code);
}
export function encode64(data) {
  return btoa(String.fromCharCode(...new Uint8Array(data))).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
function bytes(s) {
  if (typeof s !== "string" || !/^[a-zA-Z0-9_-]{1,8192}$/.test(s)) throw Error("encoding");
  const data = Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
  if (encode64(data) !== s) throw Error("encoding");
  return data;
}
export async function sha256(value) {
  const hash = await crypto.subtle.digest("SHA-256", typeof value === "string" ? utf8.encode(value) : value);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
}

export const publicKey = key => crypto.subtle.importKey("raw", bytes(key), "Ed25519", false, ["verify"]);
export const privateKey = key => crypto.subtle.importKey("pkcs8", bytes(key), "Ed25519", false, ["sign"]);
const message = (purpose, value) => utf8.encode("Nexus/v3/" + purpose + "\n" + value);
export async function signProof(key, purpose, value) {
  return encode64(await crypto.subtle.sign("Ed25519", key, message(purpose, value)));
}
export async function verifyProof(key, purpose, value, signature) {
  try {
    if (await crypto.subtle.verify("Ed25519", key, bytes(signature), message(purpose, value))) return;
  } catch { /* Uniform rejection of malformed and incorrectly signed credentials. */ }
  throw new V3Error(401, "invalid_v3_proof");
}
export async function seal(key, purpose, claims) {
  const payload = encode64(utf8.encode(JSON.stringify(claims)));
  return payload + "." + await signProof(key, purpose, payload);
}
export async function open(key, purpose, token) {
  requireV3(typeof token === "string" && token.length <= 8192, 401, "invalid_v3_grant");
  const parts = token.split(".");
  requireV3(parts.length === 2, 401, "invalid_v3_grant");
  await verifyProof(key, purpose, parts[0], parts[1]);
  let claims;
  try { claims = JSON.parse(decode.decode(bytes(parts[0]))); } catch { throw new V3Error(401, "invalid_v3_grant"); }
  const now = nowSeconds();
  const max = purpose === "challenge" ? 120 : claims?.kind === "ai" ? 60 : 30;
  requireV3(claims?.v === 3 && numeric(claims.iat) && numeric(claims.exp) && claims.iat <= now &&
    claims.exp > now && claims.exp - claims.iat <= max, 401, "expired_or_invalid_v3_time");
  return claims;
}

// The pin is provisioned out of band. Neither an HTTP header nor /health
// supplies any of these expected values.
export function checkIdentity(claims, pin) {
  requireV3(claims.iss === pin.gateway && claims.clientId === pin.client_id &&
    claims.sub === "github.com:" + pin.owner_id && numeric(pin.owner_id) &&
    claims.codespaceId === pin.codespace_id && numeric(pin.codespace_id) &&
    claims.repositoryId === pin.repository_id && numeric(pin.repository_id) &&
    claims.codespaceName === pin.codespace_name && claims.controllerId === pin.controller_id &&
    claims.instanceKey === pin.public_key && claims.buildDigest === pin.build_digest &&
    claims.registrationEpoch === pin.generation && numeric(pin.generation) &&
    claims.sessionEpoch === pin.session_epoch && validId(pin.session_epoch), 403, "v3_identity_mismatch");
}

export function validatePolicy(policy) {
  requireV3(exact(policy, ["ai", "preview", "viewer"]));
  const {ai, preview, viewer} = policy;
  if (ai !== null) requireV3(exact(ai, ["provider", "model", "budgetId", "quotaOnly", "maxTokens"]) &&
    ai.provider === "workers_ai" && typeof ai.model === "string" && /^[A-Za-z0-9@._/-]{1,128}$/.test(ai.model) &&
    validId(ai.budgetId) && ai.quotaOnly === true && numeric(ai.maxTokens) && ai.maxTokens <= 1024);
  if (preview !== null) requireV3(hexDigest(preview));
  if (viewer !== null) requireV3(exact(viewer, ["viewerId", "leaseEpoch", "origin", "mode"]) &&
    typeof viewer.viewerId === "string" && /^[a-f0-9]{32}$/.test(viewer.viewerId) &&
    numeric(viewer.leaseEpoch) && viewer.mode === "human" && typeof viewer.origin === "string" &&
    /^https:\/\/[a-z0-9.-]{1,253}$/.test(viewer.origin));
}

// These are authorization profiles, not dispatch to v2 business operations.
export function operation(op, taskId, target, policy) {
  requireV3(validId(taskId) && typeof target === "string" && typeof op === "string");
  const controller = (kind, method, scope = null) => ({kind, method, scope});
  const commands = new Map([
    ["task.start", "/task"], ["task.resume", "/resume"], ["task.stop", "/stop"],
    ["task.permission.reply", "/permission-reply"],
  ]);
  if (commands.has(op) && target === commands.get(op)) return controller("task", "POST");
  if (op === "task.status" || op === "task.events") {
    const prefix = "/" + op.slice(5) + "?since=";
    const cursor = target.slice(prefix.length).split("&")[0];
    if (/^(0|[1-9][0-9]{0,14})$/.test(cursor) && target === prefix + cursor + "&taskId=" + taskId)
      return controller("task", "GET");
  }
  if (op === "ai.infer" && policy.ai && target === "/v1/ai/chat/completions")
    return controller("ai", "POST", policy.ai);
  if (op === "preview.read" && policy.preview && target.length <= 241 && !target.includes("..") &&
      /^\/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*\/){0,7}[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:html?|js|css|json|png|jpg|svg|txt)$/.test(target))
    return controller("preview", "GET", policy.preview);
  if (op === "viewer.upgrade" && policy.viewer && target === "/live-browser/" + policy.viewer.viewerId + "/websockify")
    return controller("viewer", "GET", policy.viewer);
  if (op === "publish.prepare" && target === "/publish/prepare") return controller("publish", "POST");
  // Actual publication requires the reviewed snapshot protocol from A4.
  throw new V3Error(403, "v3_operation_forbidden");
}

export async function checkRequest(claims, {method, target, body, origin = null}) {
  const rule = operation(claims.op, claims.taskId, target, {
    ai: claims.kind === "ai" ? claims.scope : null,
    preview: claims.kind === "preview" ? claims.scope : null,
    viewer: claims.kind === "viewer" ? claims.scope : null,
  });
  requireV3((typeof body === "string" ? utf8.encode(body).length : body.byteLength) <= 32768, 413, "v3_body_too_large");
  const expectedAudience = rule.kind === "ai" ? "gateway:ai" : "controller:" + claims.controllerId;
  requireV3(claims.aud === expectedAudience && claims.kind === rule.kind &&
    method === rule.method && method === claims.method && target === claims.target &&
    (method !== "GET" || body.length === 0) && claims.bodyDigest === await sha256(body) &&
    origin === (rule.kind === "viewer" ? rule.scope.origin : null),
    403, "v3_request_mismatch");
  if (method === "POST") {
    let json;
    try { json = JSON.parse(typeof body === "string" ? body : decode.decode(body)); }
    catch { throw new V3Error(400, "invalid_v3_body"); }
    requireV3(json && typeof json === "object" && !Array.isArray(json), 400, "invalid_v3_body");
    if (rule.kind === "ai") {
      requireV3(json.model === rule.scope.model && json.nexus_quota_only === true &&
        numeric(json.max_tokens) && json.max_tokens <= rule.scope.maxTokens &&
        Object.keys(json).every(k => ["messages","model","max_tokens","nexus_quota_only","stream"].includes(k)),
        403, "v3_model_mismatch");
    } else {
      if (claims.op === "task.permission.reply") {
        requireV3(exact(json, ["taskId", "permissionId", "response"]) && validId(json.permissionId) &&
          ["once", "reject"].includes(json.response), 403, "v3_permission_mismatch");
      }
      requireV3(json.taskId === claims.taskId && !Object.hasOwn(json, "confirmPublish"), 403, "v3_task_mismatch");
    }
  }
}
