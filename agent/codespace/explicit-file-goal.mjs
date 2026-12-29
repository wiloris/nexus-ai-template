import fs from 'node:fs/promises';
import path from 'node:path';
import {constants} from 'node:fs';
import {createHash} from 'node:crypto';

// A narrow acceptance check, not an intent router: only a concrete, unambiguous
// create-file goal is eligible. A referenced prior destination is intentionally
// left to contextual execution; neither its path nor a suggested plan is authority.
export function originalGoal(goal) {
  const text=String(goal||'');
  const marker='Original user goal (authoritative; preserve every requirement):\n';
  const plan='\n\nSuggested execution plan (subordinate to the original goal; correct it if incomplete):\n';
  return text.startsWith(marker)?text.slice(marker.length).split(plan)[0]:text;
}
const safeRelative=p=>typeof p==='string'&&p.length<=240&&p.split('/').every(x=>x&&x!=='.'&&x!=='..'&&x!=='.git'&&/^[\p{L}\p{N}_.-]+$/u.test(x));
export function explicitFileGoal(goal) {
  const text=originalGoal(goal);
  // Referring to an earlier directory is not the same as a new root-relative file.
  if(/\b(?:same (?:folder|directory|place)|previous (?:folder|directory|path)|continue (?:the |that )?(?:existing|previous)|there again)\b|(?:туда же|в той же папке|в предыдущей папке|продолжи (?:предыдущ|существующ))/iu.test(text))return null;
  const file='([\\p{L}\\p{N}_.-]+(?:/[\\p{L}\\p{N}_.-]+)*\\.[\\p{L}\\p{N}]+)';
  const start=new RegExp('(?:^|[.!?]\\s+)(?:please\\s+)?(?:create|make|write|создай|сделай|запиши)\\s+(?:(?:a\\s+)?(?:new\\s+)?file(?:\\s+(?:named|called))?\\s+|(?:новый\\s+)?файл\\s+)?[\'"`«]?'+file+'[\'"`»]?(?=$|[\\s.,;!?])','iu');
  const m=text.match(start);if(!m)return null;
  // A separate explicit directory must be parsed rather than guessing root.
  const rest=text.slice(m.index+m[0].length);
  const folder=rest.match(/^\s+(?:in\s+(?:the\s+)?(?:folder|directory)|в\s+(?:папке|каталоге))\s+["'`«]?([\p{L}\p{N}_.-]+(?:\/[\p{L}\p{N}_.-]+)*)["'`»]?(?=$|[\s.,;!?])/iu);
  if(!folder&&/^\s+(?:in|inside|under|в)\s+/iu.test(rest)&&!/^\s+(?:in\s+(?:the\s+)?(?:cloud\s+Linux|workspace|current project)|в\s+(?:облачн\p{L}*\s+Linux|корне|текущ\p{L}*\s+проект\p{L}*))/iu.test(rest))return null;
  if(folder&&m[1].includes('/'))return null; // Two competing path specifications.
  const target=folder?folder[1].replace(/\.$/,'')+'/'+m[1]:m[1];
  if(!safeRelative(target))return null;
  // Only an explicit single-token byte contract makes content verification exact.
  const exact=text.match(/(?:with\s+(?:the\s+)?text|с\s+текстом)\s+["'`«]?([\p{L}\p{N}_.-]{1,256})["'`»]?\s+(?:without\s+(?:a\s+)?newline|без\s+переноса\s+строки)(?:$|[\s.!?])/iu);
  return {target,...(exact?{exact:exact[1]}:{})};
}
export function explicitFilePrompt(goal) {
  const spec=explicitFileGoal(goal);if(!spec)return '';
  return `\n\n[Controller-verified file destination: ${JSON.stringify(spec.target)} relative to the authorized current project root. This is derived from the original user request, not the suggested plan. The exact requested target must exist and be verified; do not substitute another folder.]`;
}
export async function verifyExplicitFileGoal(root,goal) {
  const spec=explicitFileGoal(goal);if(!spec)return {required:false,ok:true};
  try {
    const realRoot=await fs.realpath(root);let current=realRoot;
    for(const segment of spec.target.split('/')){
      current=path.join(current,segment);
      const st=await fs.lstat(current);if(st.isSymbolicLink())return {required:true,ok:false,reason:'goal_file_symlink'};
    }
    const handle=await fs.open(current,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try{
      const st=await handle.stat();if(!st.isFile())return {required:true,ok:false,reason:'goal_file_not_regular'};
      if(spec.exact!==undefined){const expected=Buffer.from(spec.exact);if(st.size!==expected.length)return {required:true,ok:false,reason:'goal_file_content_mismatch'};const data=await handle.readFile();if(!data.equals(expected))return {required:true,ok:false,reason:'goal_file_content_mismatch'};return {required:true,ok:true,target:spec.target,bytes:st.size,sha256:createHash('sha256').update(data).digest('hex')};}
      return {required:true,ok:true,target:spec.target,bytes:st.size};
    }finally{await handle.close()}
  }catch(err){return {required:true,ok:false,reason:err?.code==='ENOENT'?'goal_file_target_missing':'goal_file_verification_unavailable'};}
}

/** A verified file receipt is authoritative; never repeat an earlier pending model report.
 * Only for a completed independent-specialist file goal, not arbitrary analysis. */
export function verifiedSpecialistFileReceipt(goal,evidence,roles,done) {
  if(!done||!evidence?.required||!evidence.ok||!safeRelative(evidence.target)||!Array.isArray(roles)||!roles.includes('nexus-explore')||!roles.includes('nexus-review'))return null;
  const spec=explicitFileGoal(goal);if(!spec||spec.target!==evidence.target)return null;
  const exact=spec.exact!==undefined&&/^[a-f0-9]{64}$/.test(evidence.sha256||'');
  const ru=/[А-Яа-яЁё]/u.test(originalGoal(goal));
  return ru?`Готово. Файл \`${evidence.target}\` создан и проверен двумя независимыми специалистами.${exact?' Содержимое точно совпадает с запросом.':''}`:`Done. File \`${evidence.target}\` was created and checked by two independent specialists.${exact?' Its contents exactly match the request.':''}`;
}
