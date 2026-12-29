// Authorization only. Never dispatch into the legacy bearer/transport handlers.
import {V3Error, requireV3, checkIdentity, checkRequest, publicKey, signProof, open}
  from "../../gateway/cloudflare/src/controller-capability.js";

export function createControllerAuthorization({pin, signingKey, gatewayKey, fetcher = globalThis.fetch}) {
  const local = Object.freeze({...pin});
  const gateway = new URL(local.gateway);
  requireV3(gateway.protocol === "https:" && gateway.origin === local.gateway &&
    local.public_key !== gatewayKey && signingKey?.type === "private" &&
    signingKey.algorithm.name === "Ed25519", 503, "v3_pin_invalid");

  // For a trusted local provisioning channel only. Never provide a public
  // signing oracle. The private key stays outside the workspace and children.
  async function prove(challenge) {
    const claims = await open(await publicKey(gatewayKey), "challenge", challenge);
    checkIdentity(claims, {...local, session_epoch: claims.sessionEpoch});
    requireV3(claims.aud === "enroll:" + local.controller_id, 403, "v3_wrong_recipient");
    return signProof(signingKey, "enroll", challenge);
  }

  async function authorize(grant, request, kind) {
    const claims = await open(await publicKey(gatewayKey), "grant", grant);
    checkIdentity(claims, local);
    requireV3(claims.kind === kind && claims.taskId === request.taskId &&
      claims.executionEpoch === request.executionEpoch, 403, "v3_wrong_execution");
    await checkRequest(claims, request);
    const proof = await signProof(signingKey, "consume", grant);
    const response = await fetcher(gateway.origin + "/v3/controllers/consume", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(8000),
      headers: {"Content-Type": "application/json", "Cache-Control": "no-store"},
      body: JSON.stringify({grant, proof}),
    });
    requireV3(response.status === 200, [401,403,409].includes(response.status) ? response.status : 503,
      "v3_redemption_denied");
    const result = await response.json();
    requireV3(result?.authorized === true && result.jti === claims.jti && result.actionId === claims.actionId,
      503, "v3_receipt_mismatch");
    requireV3(claims.exp > Math.floor(Date.now() / 1000), 401, "v3_stale_receipt");
    return {authorized: true, authorizationOnly: true, actionId: claims.actionId, jti: claims.jti};
  }

  // This phase exposes admission checks, never a business action or stream.
  // AI is outbound only. Viewer upgrade verification does not open a socket.
  async function handle(req) {
    try {
      const headers = req.headers;
      const allowed = ["x-nexus-grant", "x-nexus-protocol", "x-nexus-task-id", "x-nexus-execution-epoch"];
      requireV3(!Object.keys(headers).some(h => h.startsWith("x-nexus-") && !allowed.includes(h)) &&
        req.url.startsWith("/v3/") && !["authorization","cookie","x-github-token","content-encoding",
        "x-http-method-override","upgrade"].some(h => headers[h] !== undefined), 400, "v3_mixed_request");
      requireV3(headers["x-nexus-protocol"] === "3" && typeof headers["x-nexus-grant"] === "string",
        401, "v3_grant_required");
      const target = req.url.slice(3);
      const kind = target.startsWith("/publish/") ? "publish" :
        target.startsWith("/live-browser/") ? "viewer" :
        ["/task","/resume","/stop","/permission-reply","/status","/events"].includes(target.split("?")[0]) ? "task" : "preview";
      const epoch = headers["x-nexus-execution-epoch"];
      requireV3(/^[1-9][0-9]{0,15}$/.test(epoch || "") && Number.isSafeInteger(Number(epoch)));
      if (req.method === "POST") requireV3(headers["content-type"] === "application/json", 415, "v3_json_required");
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        requireV3(size <= 32768, 413, "v3_body_too_large");
        chunks.push(chunk);
      }
      const result = await authorize(headers["x-nexus-grant"], {
        taskId: headers["x-nexus-task-id"], executionEpoch: Number(epoch),
        method: req.method, target, origin: headers.origin ?? null, body: Buffer.concat(chunks),
      }, kind);
      return {status: 200, result};
    } catch (error) {
      if (error instanceof V3Error) return {status: error.status, result: {error: error.message}};
      return {status: 503, result: {error: "v3_authorization_unavailable"}};
    }
  }

  return {prove, handle, authorizeAi: (grant, request) => authorize(grant, request, "ai")};
}
