// Controller-private durable browser profiles. The caller must enforce owner
// authentication, explicit retention and a confirmed clean Chromium shutdown.
// This module never becomes an MCP tool or accepts a client-supplied path.
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {constants} from 'node:fs';
import {spawn,execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createHash,randomBytes} from 'node:crypto';
const exec=promisify(execFile), helper=fileURLToPath(new URL('./native-browser-profile-archive.py',import.meta.url));
const MAX=224*1024*1024, TMPFS=0x01021994, TIMEOUT=45000;
const env={PATH:'/usr/bin:/bin',LANG:'C',HOME:'/nonexistent'};
async function directory(dir){await fs.mkdir(dir,{mode:0o700}).catch(e=>{if(e.code!=='EEXIST')throw e});const st=await fs.lstat(dir);if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==process.getuid()||(st.mode&0o077)!==0)throw Error('unsafe_native_profile_directory');}
async function regular(file,max){const h=await fs.open(file,constants.O_RDONLY|constants.O_NOFOLLOW);try{const st=await h.stat();if(!st.isFile()||st.uid!==process.getuid()||(st.mode&0o077)!==0||st.nlink!==1||st.size>max)throw Error('unsafe_native_profile_file');return st;}finally{await h.close();}}
async function absent(file){try{await fs.lstat(file);return false;}catch(e){if(e.code==='ENOENT')return true;throw e;}}
async function run(bin,args){try{return await exec(bin,args,{env,timeout:TIMEOUT,maxBuffer:16384});}catch{throw Error('native_profile_command_failed');}}
async function sync(file){const h=await fs.open(file,constants.O_RDONLY|constants.O_NOFOLLOW);try{await h.sync();}finally{await h.close();}}
async function holdLock(lockPath){
 // Separate util-linux flock process holds an OS lock until the control pipe
 // closes; controller death releases it without PID guessing. Lock path is private.
 const h=await fs.open(lockPath,constants.O_CREAT|constants.O_RDWR|constants.O_NOFOLLOW,0o600);await h.close();await regular(lockPath,0);
 const child=spawn('/usr/bin/flock',['--nonblock',lockPath,'/bin/sh','-c','printf "locked\\n"; exec cat >/dev/null'],{env,stdio:['pipe','pipe','ignore']});child.stdin.on('error',()=>{});
 const exited=new Promise(resolve=>{child.once('exit',code=>resolve(code));child.once('error',()=>resolve(-1));});
 let timer;try{await new Promise((resolve,reject)=>{let buf='';child.stdout.on('data',v=>{buf+=v;if(buf==='locked\n')resolve();else if(buf.length>7)reject(Error('native_profile_lock_failed'));});child.once('exit',()=>reject(Error('native_profile_busy')));child.once('error',()=>reject(Error('native_profile_lock_failed')));timer=setTimeout(()=>reject(Error('native_profile_lock_failed')),3000);});}catch(e){child.stdin.end();child.kill();await exited;throw e;}finally{clearTimeout(timer);}
 let released=false;return async()=>{if(released)return;released=true;child.stdin.end();await exited;};
}
async function pack(profile,recipient,out){
 // GNU/stdlib tar + age streaming, no plaintext archive written to disk.
 const a=spawn('/usr/bin/python3',[helper,'pack',profile],{env,stdio:['ignore','pipe','ignore']}),b=spawn('/usr/bin/age',['-r',recipient,'-o',out],{env,stdio:['pipe','ignore','ignore']});b.stdin.on('error',()=>{});
 const completion=c=>new Promise(resolve=>{c.once('exit',code=>resolve(code));c.once('error',()=>resolve(-1));});const done=Promise.all([completion(a),completion(b)]);a.stdout.pipe(b.stdin);
 const timer=setTimeout(()=>{a.kill('SIGKILL');b.kill('SIGKILL')},TIMEOUT);try{const codes=await done;if(codes.some(c=>c!==0))throw Error('native_profile_encryption_failed');}finally{clearTimeout(timer);}
}
export function createNativeBrowserProfileVault(controllerDir,{engineScope=null}={}){
 if(!path.isAbsolute(controllerDir)||(engineScope!==null&&!/^[a-z0-9-]{1,32}$/.test(engineScope)))throw Error('invalid_controller_state');const root=path.join(controllerDir,'native-browser-profiles-v1'+(engineScope?'-'+engineScope:''));
 const init=directory(root);init.catch(()=>{});
 async function scope(owner){if(!Number.isSafeInteger(owner)||owner<=0)throw Error('invalid_native_profile_owner');await init;const dir=path.join(root,createHash('sha256').update(JSON.stringify([1,owner])).digest('hex'));await directory(dir);return {dir,key:path.join(dir,'identity.age'),archive:path.join(dir,'profile.tar.age'),lock:path.join(dir,'lease.lock')};}
 return {
  async checkout(owner){
   const s=await scope(owner),unlock=await holdLock(s.lock);let stage=null,closed=false,finalizing=false;
   try{
    if((await fs.statfs('/dev/shm')).type!==TMPFS)throw Error('native_profile_requires_tmpfs');
    stage=await fs.mkdtemp('/dev/shm/nexus-native-profile-');await fs.chmod(stage,0o700);const profile=path.join(stage,'profile');
    const restored=!(await absent(s.archive));
    if(restored){await regular(s.archive,MAX);await regular(s.key,4096);const restore=path.join(stage,'restore.tar');await run('/usr/bin/age',['-d','-i',s.key,'-o',restore,s.archive]);await fs.chmod(restore,0o600);await regular(restore,MAX);try{await run('/usr/bin/python3',[helper,'unpack',profile]);}finally{await fs.rm(restore,{force:true});}}
    else await fs.mkdir(profile,{mode:0o700});
    const dispose=async()=>{if(closed)return;closed=true;try{await fs.rm(stage,{recursive:true,force:true});}finally{await unlock();}};
    return {profile,restored,
     async forgetSaved(){if(closed||finalizing)throw Error('native_profile_busy');finalizing=true;try{await fs.rm(s.archive,{force:true});await fs.rm(s.key,{force:true});await sync(s.dir);}finally{finalizing=false;}},
     // Only invoke after verified browser exit. A failed commit leaves lease
     // and previous archive intact for retry or explicit discard.
     async commitClosed(){if(closed||finalizing)throw Error('native_profile_lease_closed');finalizing=true;try{
      if(await absent(s.key)){await run('/usr/bin/age-keygen',['-o',s.key]);await fs.chmod(s.key,0o600);await sync(s.key);await sync(s.dir);}
      await regular(s.key,4096);const recipient=(await run('/usr/bin/age-keygen',['-y',s.key])).stdout.trim();if(!/^age1[0-9a-z]{58}$/.test(recipient))throw Error('native_profile_identity_invalid');
      const out=path.join(s.dir,'.pending-'+randomBytes(12).toString('hex'));
      try{await pack(profile,recipient,out);await fs.chmod(out,0o600);await regular(out,MAX);await sync(out);await fs.rename(out,s.archive);await sync(s.dir);}finally{await fs.rm(out,{force:true});}
      await dispose();
     }finally{finalizing=false;}},async discardClosed(){if(finalizing)throw Error('native_profile_busy');await dispose();}};
   }catch(e){if(stage)await fs.rm(stage,{recursive:true,force:true});await unlock();throw e;}
  },
  async forget(owner){const s=await scope(owner),unlock=await holdLock(s.lock);try{await fs.rm(s.archive,{force:true});await fs.rm(s.key,{force:true});await sync(s.dir);}finally{await unlock();}}
 };
}
