import fs from 'node:fs/promises';import {constants as F} from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';
const types=new Set(['.html','.htm','.css','.js','.mjs','.json','.svg','.png','.jpg','.jpeg','.webp','.ico','.txt']);
const inside=(parent,child)=>child.startsWith(parent+path.sep);const digest=b=>crypto.createHash('sha256').update(b).digest('hex');
async function durableJson(file,obj){const temp=file+'.'+crypto.randomBytes(8).toString('hex');let h;try{h=await fs.open(temp,'wx',0o600);await h.writeFile(JSON.stringify(obj));await h.sync();await h.close();h=null;await fs.rename(temp,file);const d=await fs.open(path.dirname(file),'r');try{await d.sync()}finally{await d.close()}}finally{if(h)await h.close().catch(()=>{});await fs.unlink(temp).catch(()=>{})}}
async function inspectTree(root,{maxFiles,maxBytes,copyTo=null}){
 const rows=[];let total=0,entries=0;
 async function walk(dir,rel='',depth=0){if(depth>8)throw Error('preview_depth_limit');const scan=[];const handle=await fs.opendir(dir);for await(const item of handle){if(++entries>2048)throw Error('preview_entry_limit');scan.push(item)}for(const item of scan.sort((a,b)=>a.name.localeCompare(b.name))){
  if(!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}$/.test(item.name)||item.name.includes('..')||item.name==='node_modules'||/^(?:secrets?|credentials?)(?:\.|$)/i.test(item.name))continue;
  const name=rel?rel+'/'+item.name:item.name,source=path.join(dir,item.name);if(item.isSymbolicLink())throw Error('preview_symlink_refused');
  if(item.isDirectory()){if(copyTo)await fs.mkdir(path.join(copyTo,name),{recursive:true,mode:0o700});await walk(source,name,depth+1);continue;}
  if(!item.isFile()||!types.has(path.extname(item.name).toLowerCase()))continue;
  if(rows.length>=maxFiles)throw Error('preview_file_limit');const h=await fs.open(source,F.O_RDONLY|F.O_NOFOLLOW|F.O_NONBLOCK);let bytes;
  try{const actual=await fs.realpath('/proc/self/fd/'+h.fd);if(!inside(root,actual)||actual!==source)throw Error('preview_path_alias_refused');const st=await h.stat();if(!st.isFile()||total+st.size>maxBytes)throw Error('preview_byte_limit');bytes=Buffer.alloc(st.size);let offset=0;while(offset<bytes.length){const read=await h.read(bytes,offset,bytes.length-offset,offset);if(!read.bytesRead)throw Error('preview_changed_during_copy');offset+=read.bytesRead;}const extra=await h.read(Buffer.alloc(1),0,1,offset);if(extra.bytesRead)throw Error('preview_changed_during_copy');}finally{await h.close()}
  total+=bytes.length;rows.push({path:name,bytes:bytes.length,sha256:digest(bytes)});if(copyTo)await fs.writeFile(path.join(copyTo,name),bytes,{mode:0o400,flag:'wx'});
 }}await walk(root);if(!rows.some(f=>f.path==='index.html'&&f.bytes>0))throw Error('preview_index_missing');return {files:rows,totalBytes:total,digest:digest(JSON.stringify(rows))};
}

// Model cannot access this controller-owned store. Always validate an exact
// immutable candidate, and advance a pointer only after trusted verification.
// A rejected edit never replaces last accepted preview. The user's source is
// deliberately never rolled back, overwritten, or deleted by this store.
export async function createVerifiedPreviewStore({workspaceDir,controllerStateDir,maxFiles=256,maxBytes=32*1024*1024}){
 const workspace=await fs.realpath(workspaceDir),state=await fs.realpath(controllerStateDir);
 if(state===workspace||inside(workspace,state)||inside(state,workspace))throw Error('preview_state_must_be_separate');
 const store=path.join(state,'verified-preview');await fs.mkdir(store,{recursive:true,mode:0o700});if(await fs.realpath(store)!==store)throw Error('preview_store_alias_refused');
 const pointer=path.join(store,'accepted.json');let serial=Promise.resolve();
 const getAccepted=async()=>{try{const p=JSON.parse(await fs.readFile(pointer,'utf8'));if(!/^[a-f0-9]{32}$/.test(p.version))throw Error('invalid_preview_pointer');const assets=path.join(store,p.version,'assets');if(await fs.realpath(assets)!==assets)throw Error('preview_snapshot_alias_refused');const manifest=JSON.parse(await fs.readFile(path.join(store,p.version,'manifest.json'),'utf8'));if(manifest.digest!==p.digest)throw Error('preview_manifest_mismatch');return {...p,root:assets}}catch(e){if(e.code==='ENOENT')return null;throw e;}};
 return {getAccepted,promote({taskId,sourceRoot,verify}){const run=serial.then(async()=>{if(typeof verify!=='function')throw Error('preview_verifier_required');const source=await fs.realpath(sourceRoot);if(source!==path.resolve(sourceRoot)||!inside(workspace,source)||!['demo','dist','public'].includes(path.relative(workspace,source).split(path.sep)[0]))throw Error('preview_source_not_allowed');
  const version=crypto.randomBytes(16).toString('hex'),versionDir=path.join(store,version),assets=path.join(versionDir,'assets');await fs.mkdir(assets,{recursive:true,mode:0o700});let promoted=false;
  try{const manifest=await inspectTree(source,{maxFiles,maxBytes,copyTo:assets});await durableJson(path.join(versionDir,'manifest.json'),manifest);const before=manifest.digest;
   const verdict=await verify({root:assets,manifest,taskId});if(verdict?.ok!==true||!Number.isSafeInteger(verdict.checks)||verdict.checks<1)return {ok:false,reason:'preview_verification_failed',preserved:!!(await getAccepted())};
   // A trusted verifier should only read; verify it did not alter candidate.
   const after=await inspectTree(assets,{maxFiles,maxBytes});if(after.digest!==before)return {ok:false,reason:'preview_changed_during_verification',preserved:!!(await getAccepted())};
   const accepted={version,taskId,digest:manifest.digest,checks:verdict.checks,files:manifest.files.length,totalBytes:manifest.totalBytes,acceptedAt:Date.now()};await durableJson(pointer,accepted);promoted=true;return {ok:true,...accepted};
  }finally{if(!promoted)await fs.rm(versionDir,{recursive:true,force:true}).catch(()=>{})}
 });serial=run.catch(()=>{});return run;}};
}
