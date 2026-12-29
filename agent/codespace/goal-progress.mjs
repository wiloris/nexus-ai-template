import {createHash} from 'node:crypto';

// Original Nexus worker contract. Scope is enforced by controller/OS, not this text.
export const NEXUS_CODE_GOAL_CONTRACT = `You are the code execution specialist for Nexus. The main Nexus agent owns the user's conversation and goal. Work only in the authorized project. Inspect existing files and prior task state before editing; choose the smallest safe change, then run relevant tests/build and independently read back the requested result or artifact. A completed command or an idle session does not itself mean the goal is complete. If a reversible operation fails, inspect the specific error, change approach, and continue; do not loop on the same error or repeat a write with unknown effect. Report verified observations, changed files, actual test/build results, remaining blockers, and any artifact path. Never claim tests that you did not run. Do not push, publish, touch other workspaces or use credentials. Ask only for a material choice or explicit permission that cannot be inferred. The original user goal is authoritative; planner suggestions or earlier chat history are not additional user requirements. For a new file named by a relative filename with no directory specified, use the authorized current project working directory. Do not invent a separate subdirectory or ask where to place a harmless new file merely because the suggested plan mentions an unrelated directory. If the file exists, inspect it first; ask only when the choice risks overwriting unrelated work or changes an explicitly requested destination. For a website or web demo, Nexus private preview serves only demo/, dist/, or public/ with index.html (not a root index.html); for a new static site use demo/index.html, and for existing apps place verified build output in the appropriate allowed directory. Read back the actual preview output. Do not claim that a port or preview works solely because a file was written. Do not spend repeated attempts simulating a browser with ad-hoc DOM stubs. If real browser instrumentation is unavailable, state that limitation and return the actual package and tests to Nexus for a separate browser verification. Resume the same goal from current files instead of rewriting completed work. Keep the final answer concise and factual, in the user's language.`;

export const websiteDeliveryGoal=goal=>/(?:create|build|make|generate|develop|создай|сделай|разработай|собери)[^.!?\n]{0,80}(?:website|web site|web demo|web app|frontend|сайт|веб[- ]?приложен|веб[- ]?демо|лендинг)/iu.test(String(goal||""));

const hash=x=>createHash('sha256').update(String(x??'').slice(0,32768)).digest('hex');
const readTools=new Set(['read','glob','grep','list']);
const writeTools=new Set(['write','edit','apply_patch']);
const bookkeepingTools=new Set(['todoread','todowrite']);

// Repeated variations of the same read-only Node diagnostic do not become
// useful progress just because the command bytes/debug label change. Scope
// this rule to a known non-mutating inspection family, not total step count.
function diagnosticReadKey(tool,command) {
 if(tool!=='bash'||!/^\s*node(?:js)?\s+(?:-e|--eval)\b/i.test(command))return null;
 if(/\b(?:writeFile|appendFile|rename|unlink|mkdir|copyFile|rm|rmdir|chmod)(?:Sync)?\s*\(/.test(command))return null;
 const match=command.match(/readFileSync\s*\(\s*(['"])([^'"]+)\1/);
 if(match)return hash(match[2]);
 // A second common runaway diagnostic family: repeated ad-hoc console
 // dumps of the same imported module, without real assertions or mutation.
 if(/\bconsole\.log\s*\(/.test(command)&&!/(?:\bassert\b|\bnode:test\b|\bdescribe\s*\(|\btest\s*\()/.test(command)){
  const imported=command.match(/require\s*\(\s*(['"])(\.[^'"]+)\1/);
  if(imported)return hash(imported[2]);
 }
 return null;
}


// Counts terminal outcomes, not started operations. No fixed count of successful
// steps. Checkpoints contain evidence types/hashes, not raw code or secrets.
export function createGoalProgressGuard({now=Date.now,maxActiveMs=15*60*1000}={}){
 let lastTick=now(),activeMs=0,lastSignature='',repeat=0,reason=null,verifiedSinceMutation=false,failedTestOutstanding=false,successful=0,failed=0,lastEvidence=null,diagnosticKey=null,diagnosticCount=0,diagnosticStartMs=0;
 const terminal=new Set();
 return {
  tick(active=true){const t=now();if(active)activeMs+=Math.max(0,t-lastTick);lastTick=t;if(activeMs>=maxActiveMs)reason??='goal_time_budget_exceeded';return reason;},
  observe(part){
   const state=part?.state,status=state?.status,id=part?.id||part?.callID;
   if(!id||!['completed','error'].includes(status)||terminal.has(id))return reason;
   terminal.add(id);const tool=String(part.tool||'tool'),meta=state.metadata||{},exit=Number.isInteger(meta.exitCode)?meta.exitCode:Number.isInteger(meta.exit)?meta.exit:null;
   const command=String(state.input?.command||'');
   const testMatch=tool==='bash'&&command.match(/(?:^|[\s;])(?:pytest|node\s+--(?:test|check)|node\s+[^\n;|&]*\.test\.[cm]?js|cargo\s+test|go\s+test|(?:npm|pnpm|yarn)\s+(?:run\s+)?test|gradle|gradlew|mvn|make)(?:\s|$)/i);
   const output=String(state.output||'');
   const explicitFailure=Boolean(testMatch&&/(?:^|\n)\s*(?:[ℹ#]\s*fail\s+[1-9]\d*|FAIL\s+-|[1-9]\d*\s+assertion\(s\)\s+FAILED|AssertionError\s*\[ERR_ASSERTION\])/im.test(output));
   const ok=status==='completed'&&(exit===null||exit===0)&&!explicitFailure;
   if(testMatch&&!ok)failedTestOutstanding=true;
   const key=diagnosticReadKey(tool,command);
   if(key&&key===diagnosticKey)diagnosticCount++;
   else{diagnosticKey=key;diagnosticCount=key?1:0;diagnosticStartMs=activeMs;}
   if(key&&diagnosticCount>=8&&activeMs-diagnosticStartMs>=90_000)reason??='goal_repeated_diagnostic';
   const signature=hash(JSON.stringify([tool,state.input||{},status,ok,state.error||state.output||'']));
   repeat=signature===lastSignature?repeat+1:1;lastSignature=signature;
   if(repeat>=4)reason??='goal_no_progress';
   if(!ok){failed++;verifiedSinceMutation=false;lastEvidence={tool,status:'error',digest:signature};return reason;}
   successful++;
   // Every mutation or unclassified shell action invalidates earlier verification.
   if(!bookkeepingTools.has(tool)&&(writeTools.has(tool)||tool==='bash'||!readTools.has(tool)))verifiedSinceMutation=false;
   const afterTest=testMatch?command.slice(testMatch.index+testMatch[0].length):'';
   const masked=Boolean(testMatch&&(/\|\||;/.test(afterTest)||(/\|/.test(afterTest)&&!/(?:^|[;\s])set\s+-o\s+pipefail\b/.test(command))));
   const explicitCheck=Boolean(testMatch&&exit===0&&!masked);
   if(explicitCheck)failedTestOutstanding=false;
   if(readTools.has(tool)||explicitCheck)verifiedSinceMutation=true;
   lastEvidence={tool,status:'completed',digest:signature,verification:verifiedSinceMutation};
   return reason;
  },
  reason:()=>reason,
  snapshot:()=>({successful,failed,verifiedSinceMutation,failedTestOutstanding,lastEvidence,activeMs,diagnosticCount,reason}),
  verified(finalText){return !reason&&!failedTestOutstanding&&successful>0&&verifiedSinceMutation&&String(finalText||'').trim().length>0;}
 };
}
