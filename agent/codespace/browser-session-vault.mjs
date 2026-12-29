// Controller-private, owner/site-bound session state. Never mounted into code agents.
import fs from 'node:fs/promises';
import path from 'node:path';
import {constants} from 'node:fs';
import {randomBytes,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
const MAX=256*1024, TTL=30*24*60*60*1000;
async function readFile(file,max){const h=await fs.open(file,constants.O_RDONLY|constants.O_NOFOLLOW);try{const st=await h.stat();if(!st.isFile()||st.size>max)throw Error('invalid_session_file');return await h.readFile();}finally{await h.close();}}
function scopedState(raw,origin){
 const url=new URL(origin),host=url.hostname;const state=JSON.parse(raw.toString('utf8'));
 if(!Array.isArray(state.cookies)||!Array.isArray(state.origins)||state.cookies.length>1000||state.origins.length>100)throw Error('invalid_browser_state');
 const cookies=state.cookies.filter(c=>{const d=typeof c.domain==='string'?c.domain.replace(/^\./,''):'';return d.includes('.')&&(host===d||host.endsWith('.'+d))&&typeof c.name==='string'&&typeof c.value==='string';});
 const origins=state.origins.filter(o=>o.origin===url.origin&&Array.isArray(o.localStorage));
 const data=Buffer.from(JSON.stringify({cookies,origins}));if(data.length>MAX)throw Error('browser_state_too_large');return data;
}
export function createBrowserSessionVault(controllerDir,{now=Date.now}={}){
 if(!path.isAbsolute(controllerDir))throw Error('invalid_controller_state');
 const dir=path.join(controllerDir,'browser-session-v1');
 const init=(async()=>{await fs.mkdir(dir,{mode:0o700});})().catch(e=>{if(e.code!=='EEXIST')throw e;}).then(async()=>{const st=await fs.lstat(dir);if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==process.getuid()||(st.mode&0o077)!==0)throw Error('unsafe_browser_session_directory');const keyPath=path.join(dir,'key');try{await fs.writeFile(keyPath,randomBytes(32),{mode:0o600,flag:'wx'});}catch(e){if(e.code!=='EEXIST')throw e;}const k=await readFile(keyPath,32);if(k.length!==32)throw Error('invalid_session_key');return k;});init.catch(()=>{});
 const scope=(owner,origin)=>{if(!Number.isSafeInteger(owner)||owner<=0)throw Error('invalid_owner');const u=new URL(origin);if(u.origin!==origin||!['https:','http:'].includes(u.protocol))throw Error('invalid_origin');const aad=Buffer.from(JSON.stringify([1,owner,origin]));return {aad,file:path.join(dir,createHash('sha256').update(aad).digest('hex')+'.enc')};};
 return {async available(){try{await init;return true;}catch{return false;}},async save(owner,origin,raw){const key=await init;const {aad,file}=scope(owner,origin);const state=scopedState(raw,origin);const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(aad);const plain=Buffer.from(JSON.stringify({until:now()+TTL,state:JSON.parse(state)}));const encrypted=Buffer.concat([cipher.update(plain),cipher.final()]);const tmp=file+'.'+randomBytes(8).toString('hex');try{await fs.writeFile(tmp,Buffer.concat([iv,cipher.getAuthTag(),encrypted]),{flag:'wx',mode:0o600});await fs.rename(tmp,file);}finally{await fs.rm(tmp,{force:true});}},async load(owner,origin){const key=await init;const {aad,file}=scope(owner,origin);let doc;try{doc=await readFile(file,MAX+4096);}catch(e){if(e.code==='ENOENT')return null;throw e;}if(doc.length<29)throw Error('invalid_session_file');const decipher=createDecipheriv('aes-256-gcm',key,doc.subarray(0,12));decipher.setAAD(aad);decipher.setAuthTag(doc.subarray(12,28));const row=JSON.parse(Buffer.concat([decipher.update(doc.subarray(28)),decipher.final()]));if(!Number.isFinite(row.until)||row.until<=now()){await fs.rm(file,{force:true});return null;}return scopedState(Buffer.from(JSON.stringify(row.state)),origin);},async forget(owner,origin){await init;await fs.rm(scope(owner,origin).file,{force:true});}};
}
