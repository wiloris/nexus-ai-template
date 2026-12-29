import {createHash,randomBytes} from "node:crypto";
// OpenCode 2.6.7 adapter, deliberately independent of the V1 runtime.
// A root idle event is NOT a terminal result: background subagents can
// deliver synthetic messages and restart the parent. Never treat a "tool
// completed" result from the subagent tool as child completion either.
const isTool = part => part?.type === 'tool';
const textOf = msg => (msg?.content || []).filter(p => p.type === 'text').map(p => p.text).join('\n').trim();
const result = (state, reason, extra={}) => ({state, reason, ...extra});

// Defensive acceptance check for an explicit, positive request for a pair of specialists, not a routing heuristic.
export function explicitIndependentPair(goal) {
  const original=String(goal||'').replace(/^Original user goal \(authoritative; preserve every requirement\):\n/,'').split('\n\nSuggested execution plan (subordinate to the original goal; correct it if incomplete):\n')[0];
  return /(?:^|[.!?]\s+)(?:please\s+)?(?:ask|use|delegate to|launch|call)\s+(?:two|2)\s+independent\s+(?:read[- ]only\s+)?(?:specialists|subagents)\b/iu.test(original)
      || /(?:^|[.!?]\s+)(?:попроси|запусти|привлеки|задействуй)\s+(?:двух|2)\s+независимых\s+(?:субагентов|специалистов)/iu.test(original);
}
export function inspectV2Turn({rootId, promptId, context, active, inbox, children, knownChildren=[], requiredAgents=[]}) {
  if (!rootId || !promptId || !Array.isArray(context) || !active || !Array.isArray(inbox) || !children) return result('unknown','missing_snapshot');
  const marker = context.findIndex(m => m.type === 'user' && m.id === promptId);
  if (marker < 0) return result(inbox.some(m => m.id === promptId) || active[rootId] ? 'running':'unknown','prompt_not_delivered');
  const turn = context.slice(marker + 1);
  if (turn.some(m=>m.type==='user')) return result('unknown','unexpected_new_user_turn');
  const delegated = new Map();
  for (let i=0;i<turn.length;i++) {
    const m=turn[i];
    if(m.type!=='assistant') continue;
    for (const p of (m.content||[]).filter(isTool)) {
      if(p.name !== 'subagent') continue;
      if(p.state?.status === 'error') continue; // Failed launch: no invented child.
      if(p.state?.status !== 'completed') return result('running','delegation_pending');
      const childId=p.state.metadata?.sessionID;
      if(typeof childId!=='string' || childId===rootId) return result('unknown','delegation_without_child_id');
      delegated.set(childId,i); // Same child may receive follow-up work.
    }
  }
  const ids=[...delegated.keys()];
  if(active[rootId] || inbox.length || [...ids,...knownChildren].some(id=>active[id])) return result('running','sessions_active',{childIds:ids});
  let lastDelivery=-1;
  for (const [id,launch] of delegated) {
    const child=children[id];
    if(!child || child.id!==id || child.parentID!==rootId) return result('unknown','child_not_bound',{childIds:ids});
    if(!child.outcome) return result('running','child_not_terminal',{childIds:ids});
    let delivered=-1;
    for(let i=launch+1;i<turn.length;i++) {
      const m=turn[i];
      if(m.type==='synthetic' && m.metadata?.source==='subagent' && m.metadata?.childID===id && m.metadata?.state==='completed' && (!Number.isFinite(child.time?.idle) || !Number.isFinite(m.time?.created) || m.time.created>=child.time.idle)) delivered=i;
    }
    if(child.outcome!=='succeeded') return result('incomplete','child_'+child.outcome,{childIds:ids});
    if(delivered<0) return result('running','child_result_not_integrated',{childIds:ids});
    lastDelivery=Math.max(lastDelivery,delivered);
  }
  const last=turn.at(-1);
  if(last?.type!=='idle') return result('running','no_durable_terminal',{childIds:ids,lastMessageId:last?.id??null});
  if(last.outcome!=='succeeded') return result('incomplete','root_'+last.outcome,{childIds:ids});
  // The final assistant text must postdate the latest child delivery, not the
  // parent’s initial "I started two agents" message or an earlier idle.
  const finalIndex=turn.findLastIndex(m=>m.type==='assistant');
  const final=turn[finalIndex];
  const lastCompaction=turn.findLastIndex(m=>m.type==='compaction');
  // A compaction can have its own idle marker. Earlier assistant prose is not
  // a new terminal response, even if the historical tool evidence is present.
  if(lastCompaction>=0&&finalIndex<=lastCompaction)return result('unknown','post_compaction_final_unconfirmed',{childIds:ids});
  // These roles come only from bound, succeeded children whose results were
  // actually delivered. Model prose never counts as a specialist result.
  const completedAgents=[...new Set(ids.map(id=>children[id]?.agent).filter(a=>a==='nexus-explore'||a==='nexus-review'))];
  const missingAgents=requiredAgents.filter(agent=>!completedAgents.includes(agent));
  if(missingAgents.length)return result('incomplete','required_specialists_missing',{childIds:ids,completedAgents,missingAgents,...(final?.finish==='stop'&&finalIndex>lastDelivery&&textOf(final)?{finalText:textOf(final)}:{})});
  if(finalIndex<=lastDelivery || final?.finish!=='stop' || !textOf(final)) return result('incomplete','no_final_answer',{childIds:ids});
  return result('candidate','all_sessions_terminal',{childIds:ids,...(completedAgents.length?{completedAgents}:{}),finalText:textOf(final),finalMessageId:final.id});
}

export function v2ChildIds(context,promptId) {
  const start=context.findIndex(m=>m.type==='user'&&m.id===promptId);
  if(start<0)return [];
  return [...new Set(context.slice(start+1).flatMap(m=>m.type==='assistant'?(m.content||[]).filter(p=>p.type==='tool'&&p.name==='subagent'&&p.state?.status==='completed').map(p=>p.state.metadata?.sessionID):[]).filter(id=>typeof id==='string'))];
}

// Only expose a typed provider condition, never a raw upstream response or secret.
export function hasV2QuotaFailure(context) {
  const terminal=(context||[]).findLast(m=>m.type==='idle'||(m.type==='assistant'&&m.error));
  return terminal?.error?.type==='provider.quota';
}
// The active context is not a transcript: V2 drops pre-compaction messages.
// Read history only when the exact journaled user marker is missing. Walk
// newest-first pages until that marker, then restore chronological order.
// No new admission may be inferred from a failed, partial or absent history.
export async function readV2PromptHistory(client,{rootId,promptId,signal}) {
  const options=signal?{signal}:undefined;
  const activeContext=await client.session.context({sessionID:rootId},options);
  const marker=m=>m?.type==='user'&&m.id===promptId;
  if(!Array.isArray(activeContext))return {context:[],reason:'prompt_history_unavailable'};
  if(activeContext.some(marker))return {context:activeContext,recovered:false};
  const failed=reason=>({context:activeContext,reason});
  if(typeof client.message?.list!=='function')return failed('prompt_history_unavailable');
  try{
    const messages=[],ids=new Set(),cursors=new Set();let cursor;
    // At most 1200 messages per fallback; an older marker remains uncertain.
    for(let page=0;page<12;page++){
      const response=await client.message.list({sessionID:rootId,limit:100,...(cursor?{cursor}:{order:'desc'})},options);
      if(!Array.isArray(response?.data)||!response.cursor||typeof response.cursor!=='object'||response.data.length>100)return failed('prompt_history_invalid');
      for(const m of response.data){
        if(!m||typeof m.id!=='string'||!m.id||ids.has(m.id))return failed('prompt_history_invalid');
        ids.add(m.id);messages.push(m);
      }
      const at=messages.findIndex(marker);
      if(at>=0){
        const history=messages.slice(0,at+1).reverse();
        // Confirm that both independent views end in the same complete ordered
        // active suffix. Concurrent compaction/admission is not a terminal proof.
        if(!activeContext.length||activeContext.length>history.length||
           activeContext.some((m,i)=>m.id!==history[history.length-activeContext.length+i]?.id||
                                      m.type!==history[history.length-activeContext.length+i]?.type))
          return failed('prompt_history_snapshot_changed');
        return {context:history,recovered:true};
      }
      const next=response.cursor.next;
      if(next===null||next===undefined)return failed('prompt_history_absent');
      if(typeof next!=='string'||!next||!response.data.length||cursors.has(next))return failed('prompt_history_invalid');
      cursors.add(next);cursor=next;
    }
    return failed('prompt_history_limit');
  }catch(error){if(signal?.aborted)throw error;return failed('prompt_history_unavailable');}
}

export async function readV2Turn(client,{rootId,promptId,signal,goalGuard=null,requiredAgents=[]}) {
  const options=signal?{signal}:undefined;
  const snapshot=await readV2PromptHistory(client,{rootId,promptId,signal});
  const context=snapshot.context;
  if(goalGuard){goalGuard.tick(true);replayV2RootEvidence(context,promptId,goalGuard);if(goalGuard.reason())return result("incomplete",goalGuard.reason(),{evidence:goalGuard.snapshot()});}
  const ids=v2ChildIds(context,promptId);
  const children=Object.fromEntries(await Promise.all(ids.map(async id=>[id,await client.session.get({sessionID:id},options)])));
  const siblingPage=await client.session.list({parentID:rootId,limit:100},options);
  const knownChildren=(siblingPage?.data||[]).filter(s=>s.parentID===rootId).map(s=>s.id);
  const inbox=await client.session.inbox.list({sessionID:rootId},options);
  const active=await client.session.active(options);
  if(snapshot.reason)return result(inbox.some(m=>m.id===promptId)||active[rootId]?'running':'unknown',snapshot.reason);
  const state=inspectV2Turn({rootId,promptId,context,children,inbox,active,knownChildren,requiredAgents});
  if(state.state==='incomplete' && ['child_failed','root_failed'].includes(state.reason)) {
    const rootTurn=context.slice(context.findIndex(m=>m.type==='user'&&m.id===promptId)+1);
    if(hasV2QuotaFailure(rootTurn))return {...state,reason:'provider_quota_exceeded'};
    for(const id of state.childIds||[]) {
      if(children[id]?.outcome!=='failed')continue;
      try{if(hasV2QuotaFailure(await client.session.context({sessionID:id},options)))return {...state,reason:'provider_quota_exceeded'};}catch{/* Preserve the original failure if diagnostic lookup is unavailable. */}
    }
  }
  if(state.state==='candidate'||state.reason==='required_specialists_missing'){
    const freshSnapshot=await readV2PromptHistory(client,{rootId,promptId,signal});
    const fresh=freshSnapshot.context;
    const freshInbox=await client.session.inbox.list({sessionID:rootId},options);
    const freshActive=await client.session.active(options);
    if(freshSnapshot.reason || ((snapshot.recovered||freshSnapshot.recovered)&&JSON.stringify(fresh)!==JSON.stringify(context)) ||
       fresh.at(-1)?.id!==context.at(-1)?.id || freshInbox.length || [rootId,...knownChildren,...ids].some(id=>freshActive[id]))return result('running','snapshot_changed',{childIds:ids});
  }
  return state;
}

// Translate native V2 tool records to the existing Nexus evidence guard.
// This intentionally excludes child text and delegated-job admission. V2 tool
// calls are stored within assistant messages, not V1 message.part events.
export function replayV2RootEvidence(context,promptId,guard){
  const start=context.findIndex(m=>m.type==='user'&&m.id===promptId);
  if(start<0)return null;
  for(const m of context.slice(start+1)){
    if(m.type==='user')break;
    if(m.type!=='assistant')continue;
    for(const p of (m.content||[]).filter(isTool)){
      if(p.name==='subagent')continue;
      if(!['completed','error'].includes(p.state?.status))continue;
      const output=(p.state.content||[]).filter(x=>x.type==='text').map(x=>x.text).join('\n');
      guard.observe({id:m.id+':'+p.id,tool:p.name==='shell'?'bash':p.name,state:{status:p.state.status,input:p.state.input,metadata:p.state.metadata,output,error:p.state.error}});
    }
  }
  return guard.snapshot();
}

// Journal intent before sending the new V2 inbox request. Reuse an exact ID
// after transport loss; never generate a distinct prompt for a retry.
const promptDigest=text=>createHash('sha256').update(text).digest('hex');
export function createV2PromptIntent(rootId,text){
  if(!rootId||typeof text!=='string'||!text.trim())throw new Error('invalid_v2_prompt_intent');
  return {rootId,promptId:'msg_'+randomBytes(16).toString('hex'),digest:promptDigest(text)};
}
export async function admitV2Prompt(client,intent,text,{persistIntent,signal}={}){
  if(!intent?.rootId||!/^msg_[0-9a-f]{32}$/.test(intent.promptId)||intent.digest!==promptDigest(text)||typeof persistIntent!=='function')throw new Error('v2_prompt_intent_mismatch');
  // persistIntent resolves only after the actual durable journal write.
  await persistIntent(intent);
  const options=signal?{signal}:undefined;
  try{const receipt=await client.session.prompt({sessionID:intent.rootId,id:intent.promptId,text},options);if(receipt?.id!==intent.promptId||receipt?.sessionID!==intent.rootId)throw new Error('v2_prompt_receipt_mismatch');return {state:'admitted',promptId:intent.promptId};}
  catch(err){
    if(signal?.aborted)throw err;
    // A lost HTTP response may already have admitted or delivered the prompt.
    // Read-back rather than generating another logical operation.
    const [snapshot,inbox]=await Promise.all([readV2PromptHistory(client,{rootId:intent.rootId,promptId:intent.promptId,signal}),client.session.inbox.list({sessionID:intent.rootId},options)]);
    if(snapshot.context.some(m=>m.id===intent.promptId&&m.type==='user')||inbox.some(m=>m.id===intent.promptId))return {state:'admitted',promptId:intent.promptId};
    return {state:'unknown',promptId:intent.promptId};
  }
}
