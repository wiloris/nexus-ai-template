import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {createV2WakeHints} from './opencode-v2-wake.mjs';
import {createGoalProgressGuard} from './goal-progress.mjs';
import {explicitFilePrompt} from './explicit-file-goal.mjs';
import {createV2PromptIntent,admitV2Prompt,readV2Turn,replayV2RootEvidence,explicitIndependentPair,readV2PromptHistory} from './opencode-v2-lifecycle.mjs';

// Controller-owned durable intent, never mounted into a model's workspace.
export async function makeV2Journal(statePath,taskId){
  const dir=path.join(path.dirname(statePath),'v2-intents');await fs.mkdir(dir,{recursive:true,mode:0o700});
  const file=path.join(dir,crypto.createHash('sha256').update(taskId).digest('hex')+'.json');
  return {async read(){try{return JSON.parse(await fs.readFile(file,'utf8'))}catch(e){if(e.code==='ENOENT')return null;throw e}},async write(record){const temp=file+'.'+crypto.randomBytes(8).toString('hex');let h;try{h=await fs.open(temp,'wx',0o600);await h.writeFile(JSON.stringify(record));await h.sync();await h.close();h=null;await fs.rename(temp,file);const d=await fs.open(dir,'r');try{await d.sync()}finally{await d.close()}}finally{if(h)await h.close().catch(()=>{});await fs.unlink(temp).catch(()=>{})}}};
}

export async function interruptV2Tree(client,rootId){
  const opts={signal:AbortSignal.timeout(2500)};
  try{const children=await client.session.list({parentID:rootId,limit:100},opts);await Promise.all((children.data||[]).filter(s=>s.parentID===rootId).map(s=>client.session.interrupt({sessionID:s.id},opts).catch(()=>{})))}catch{}
  const receipt=await client.session.interrupt({sessionID:rootId},opts).catch(()=>null);
  return receipt?.interrupted===true;
}

export async function runNexusV2Session({client,task,root,prompt,modelId,journal,persistSession,signal,onStep=()=>{},onAbortBinding=()=>{},pollMs=650,eventReadbackMs=3000,eventReconnectMs=500,allowContinuation=false}){
  const options=()=>({signal:AbortSignal.any([signal,AbortSignal.timeout(7000)])});
  const requestedAgents=explicitIndependentPair(task.prompt||prompt)?['nexus-explore','nexus-review']:[];
  let requiredAgents=requestedAgents, repair=null;
  let saved=await journal.read(),rootId=task.sessionId;
  if(saved&&saved.rootId!==rootId){if(!rootId)rootId=saved.rootId;else throw Error('v2_journal_session_mismatch')}
  if(!rootId){const created=await client.session.create({location:{directory:root},agent:'nexus-root',model:{providerID:'nexus',id:modelId},title:task.taskId},options());rootId=created.id;if(!rootId)throw Error('v2_session_missing');await persistSession(rootId);}
  else{const current=await client.session.get({sessionID:rootId},options());if(current.id!==rootId||current.location?.directory!==root||current.agent!=='nexus-root'||current.model?.providerID!=='nexus'||current.model?.id!==modelId)throw Error('v2_session_binding_mismatch');await persistSession(rootId);}
  onAbortBinding(()=>interruptV2Tree(client,rootId));
  let intent,text,state;
  if(saved){if(saved.modelId!==modelId||saved.taskId!==task.taskId)throw Error('v2_journal_selection_mismatch');intent=saved.intent;text=saved.text;
    if(!saved.terminal){
      if(saved.repair){
        const r=saved.repair;
        if(!Array.isArray(r.completedAgents)||!Array.isArray(r.missingAgents)||!r.missingAgents.length||!Number.isFinite(r.elapsedMs)||r.elapsedMs<0||r.elapsedMs>=15*60*1000||!/^msg_[0-9a-f]{32}$/.test(r.originalPromptId||'')||r.originalPromptId===intent.promptId||
          r.completedAgents.length+r.missingAgents.length!==requestedAgents.length||new Set([...r.completedAgents,...r.missingAgents]).size!==requestedAgents.length||[...r.completedAgents,...r.missingAgents].some(a=>!requestedAgents.includes(a)))throw Error('v2_repair_journal_mismatch');
        repair=r;requiredAgents=r.missingAgents;
      }
      state=await readV2Turn(client,{rootId,promptId:intent.promptId,signal:options().signal,requiredAgents});
      // An orderly restart can interrupt an execution before V2 writes its idle marker.
      // A genuine interrupt receipt in our own journal plus two stable quiescent
      // native snapshots allows an explicit resume in the SAME session, not a
      // replay of the original request. Absent that proof, do not invent a new turn.
      if(allowContinuation&&saved.interruptionConfirmed===true&&state.reason==='no_durable_terminal'&&state.lastMessageId){
        await delay(pollMs,undefined,{signal});
        const check=await readV2Turn(client,{rootId,promptId:intent.promptId,signal:options().signal,requiredAgents});
        if(check.reason==='no_durable_terminal'&&check.lastMessageId===state.lastMessageId){
          await journal.write({...saved,terminal:true});
          // For a read-only corrective turn preserve the scope and original role proof.
          intent=null;state=null; if(repair)text=saved.text;
        }else state=check;
      }
      // A missing user marker is never a reason to submit a persisted prompt
      // again. The active context, bounded transcript and inbox are separate
      // views; an absent marker is not a durable receipt of non-admission.
      if(state?.state==='incomplete'&&state.reason!=='required_specialists_missing'){
        // A durable terminal failure can be followed by an explicit resume. Seal the old intent first.
        await journal.write({...saved,terminal:true});intent=null;state=null;if(repair)text=saved.text;else requiredAgents=requestedAgents;
      }
      // Candidate/running/other unknown snapshots keep the original intent. A
      // temporarily idle worker or uncertain child delivery is not permission
      // to submit a second user prompt. Poll or return INCOMPLETE instead.
    }else{intent=null;state=null;}
  }
  if(!intent){text=repair?text:prompt+explicitFilePrompt(task.prompt||prompt);intent=createV2PromptIntent(rootId,text)}
  const publishIntent=async i=>{saved={taskId:task.taskId,rootId,modelId,intent:i,text,terminal:false,...(repair?{repair}:{})};await journal.write(saved)};
  let observingPriorIntent=Boolean(state&&allowContinuation);
  if(!state){const admission=await admitV2Prompt(client,intent,text,{persistIntent:publishIntent,signal:options().signal});if(admission.state!=='admitted')return {state:'incomplete',reason:'v2_admission_unknown',promptId:intent.promptId};}
  let goalGuard=createGoalProgressGuard({maxActiveMs:repair?15*60*1000-repair.elapsedMs:15*60*1000});let step=0,lastReason=null,failures=0,unknownCount=0,orphanCount=0;
  const observed=new Set();
  const wake=createV2WakeHints({client,rootId,signal,minMs:pollMs,maxMs:eventReadbackMs,reconnectMs:eventReconnectMs});
  try { while(!signal.aborted){
    try{
      const {context}=await readV2PromptHistory(client,{rootId,promptId:intent.promptId,signal:options().signal});const from=context.findIndex(x=>x.type==='user'&&x.id===intent.promptId);
      if(from>=0)for(const m of context.slice(from+1)){if(m.type==='user')break;if(m.type!=='assistant')continue;for(const p of m.content||[]){if(p.type!=='tool'||!['completed','error'].includes(p.state?.status))continue;
        if(repair&&!['read','glob','grep','list','subagent'].includes(p.name)){
          await interruptV2Tree(client,rootId);await journal.write({...saved,terminal:true});
          return {state:'incomplete',reason:'repair_forbidden_tool',promptId:intent.promptId,step,evidence:goalGuard.snapshot(),verified:false};
        }
        const key=m.id+':'+p.id;if(observed.has(key))continue;observed.add(key);step++;await onStep({step,action:p.name,partKey:crypto.createHash('sha256').update(intent.promptId+':'+key).digest('hex')});}}
      state=await readV2Turn(client,{rootId,promptId:intent.promptId,signal:options().signal,goalGuard,requiredAgents});failures=0;wake.addChildren(state.childIds);
      if(state.state==='candidate'||state.state==='incomplete'){
        const evidence=goalGuard.snapshot();
        // Bounded correction, never a repetition of the original write. Only
        // after a fresh durable terminal, integrated actual children, and root
        // readback do we send a new, journaled review-only turn. Resume reuses
        // its exact prompt ID; the already proved role is not requested twice.
        if(state.reason==='required_specialists_missing'&&!repair&&requestedAgents.length&&state.finalText&&goalGuard.verified(state.finalText)&&state.missingAgents?.length){
          const completedAgents=requestedAgents.filter(a=>state.completedAgents?.includes(a));
          const missingAgents=requestedAgents.filter(a=>!completedAgents.includes(a));
          if(missingAgents.length){
            repair={originalPromptId:intent.promptId,completedAgents,missingAgents,elapsedMs:evidence.activeMs};requiredAgents=missingAgents;
            text=`Verification correction for the same task. The following required specialist roles were not actually completed: ${missingAgents.join(', ')}. Already verified specialist roles: ${completedAgents.join(', ')||'none'}. Do not redo the task or edit any files. Launch exactly the missing named read-only specialist(s) via the native subagent tool, await their terminal results, then independently read the existing artifact(s) with the native read tool. Report the observed results concisely. No shell, writes, publication or new work. Original user goal: ${task.prompt||prompt}`;
            intent=createV2PromptIntent(rootId,text);observingPriorIntent=false;goalGuard=createGoalProgressGuard({maxActiveMs:15*60*1000-repair.elapsedMs});lastReason=null;unknownCount=0;
            const admission=await admitV2Prompt(client,intent,text,{persistIntent:publishIntent,signal:options().signal});
            if(admission.state!=='admitted')return {state:'incomplete',reason:'v2_repair_admission_unknown',promptId:intent.promptId,step,evidence,verified:false};
            continue;
          }
        }
        const verified=state.state==='candidate'&&goalGuard.verified(state.finalText);
        if(state.state==='incomplete')await interruptV2Tree(client,rootId);
        await journal.write({...saved,taskId:task.taskId,rootId,modelId,intent,text,terminal:true});
        return {...state,completedAgents:[...new Set([...(repair?.completedAgents||[]),...(state.completedAgents||[])])],repaired:Boolean(repair),promptId:intent.promptId,step,evidence,verified};
      }
      orphanCount=observingPriorIntent&&state.reason==='no_durable_terminal'?(state.reason===lastReason?orphanCount+1:1):0;
      if(orphanCount>=3)return {state:'incomplete',reason:'v2_interruption_unconfirmed',promptId:intent.promptId,step,evidence:goalGuard.snapshot()};
      unknownCount=state.state==='unknown'?(state.reason===lastReason?unknownCount+1:1):0;
      if(unknownCount>=3){return {state:'incomplete',reason:state.reason,promptId:intent.promptId,step,evidence:goalGuard.snapshot()}}
      lastReason=state.reason;
    }catch(error){if(signal.aborted)break;if(++failures>=3)return {state:'incomplete',reason:'v2_observation_unavailable',promptId:intent.promptId,step,evidence:goalGuard.snapshot()};}
    await wake.wait();
  }} finally {await wake.close();}
  const confirmed=await interruptV2Tree(client,rootId);
  if(confirmed&&saved&&!saved.terminal)await journal.write({...saved,interruptionConfirmed:true});
  const err=Error('cancelled');err.code='CANCELLED';throw err;
}
