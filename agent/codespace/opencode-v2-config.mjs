import {NEXUS_CODE_GOAL_CONTRACT} from './goal-progress.mjs';
const rule=(action,resource,effect)=>({action,resource,effect});
const names=['nexus-explore','nexus-review'];
const reads=['read','glob','grep','list'];
export function buildV2ManagedConfig({modelId,llmBaseUrl,llmApiKey,readOnly=false}) {
  if(!modelId||!llmApiKey||!/^http:\/\/127\.0\.0\.1:\d+\/v1\/ai$/.test(llmBaseUrl)) throw new Error('invalid_v2_pinned_proxy');
  const model='nexus/'+modelId;
  const restricted=[rule('*','*','deny'),...reads.map(t=>rule(t,'*','allow')),rule('external_directory','*','deny')];
  const shellBlocked=['*git*push*','*git*remote*','*gh*auth*','*gh*repo*delete*','*gh*pr*merge*','*gh*release*','*npm*publish*','*yarn*publish*','*pnpm*publish*','*wrangler*deploy*','*sudo*','*ssh*','*scp*','*curl*','*wget*','*nc *','*ncat*','*socat*','*rm*-rf*/*','*rm*-rf*~*','*rm*-rf*..*'];
  const rootPermissions=[...restricted,...(readOnly?[]:[rule('edit','*','allow'),rule('shell','*','allow'),...shellBlocked.map(r=>rule('shell',r,'deny'))]),...names.map(n=>rule('subagent',n,'allow'))];
  const policyAllow=[...reads.map(t=>`${t}:*`),...names.map(n=>`subagent:${n}`),...(readOnly?[]:['edit:*','shell:*'])];
  const child=(description,system)=>({mode:'subagent',description,model,system,permissions:restricted});
  // Must be mounted read-only at /etc/opencode/opencode.json inside the
  // sandbox (not just a project config). OS/network isolation and the pinned
  // upstream proxy are mandatory independent enforcement layers.
  return {model,default_agent:'nexus-root',providers:{nexus:{name:'Nexus pinned gateway',package:'@opencode/ai/providers/openai-compatible',settings:{baseURL:llmBaseUrl,apiKey:llmApiKey},models:{[modelId]:{name:modelId,capabilities:{tools:true}}}}},
    permissions:restricted,agents:{
      'nexus-root':{mode:'primary',description:'Nexus code specialist',model,system:NEXUS_CODE_GOAL_CONTRACT+' Use native subagent tool for independent findings. If the original user explicitly requires independent specialists, it is mandatory: launch nexus-explore and nexus-review, await their real results, integrate both, and independently use the native read tool after any edits or shell actions. Shell cat/ls alone is not final verification. The original user goal takes precedence over a suggested execution plan. Do not duplicate specialist work or claim completion while required evidence is missing.',permissions:rootPermissions},
      'nexus-explore':child('Read-only independent exploration','Inspect actual files in the authorized workspace, report precise evidence. No writes, shell, delegation or external network.'),
      'nexus-review':child('Read-only independent review','Review actual implementation and identify defects or missing evidence. Return findings to root. No edits, shell, delegation or external network.')},
    policies:[rule('provider.use','*','deny'),rule('provider.use','nexus','allow'),...['integration.connect','mcp.use','skill.use','plugin.use','websearch.use','experimental.server.pair'].map(a=>rule(a,'*','deny')),rule('tool.use','*','deny'),...policyAllow.map(p=>rule('tool.use',p,'allow')),...shellBlocked.map(r=>rule('tool.use','shell:'+r,'deny')),rule('tool.use','external_directory:*','deny')]};
}
