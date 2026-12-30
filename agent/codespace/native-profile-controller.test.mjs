import {test} from 'node:test';import assert from 'node:assert/strict';import {createLinuxBrowserService,dockerBrowserSpec} from './linux-browser.mjs';
const url='https://the-internet.herokuapp.com/';const snapshot=[{type:'text',text:`### Page\n- Page URL: ${url}\n- Page Title: Neutral fixture\n### Snapshot r1\n\x60\x60\x60yaml\n- heading "Neutral fixture"\n\x60\x60\x60`}];
function fixture({restored=false,enabled=true}={}){const calls=[],vault={};let auth=false,secret=false,forget=0;const s=createLinuxBrowserService({liveViewerEnabled:true,navigationPermissionsEnabled:true,nativeProfileVault:enabled?vault:null,factory:async options=>{calls.push(['factory',options.nativeProfile]);return {liveViewer:{socketPath:'/tmp/neutral'},navigationPermission:{pending:()=>null},profilePersistence:options.nativeProfile?{restored,forget:async()=>{forget++}}:undefined,offered:new Map(),human:async(op)=>{if(op==='inspect')return {origin:new URL(url).origin,authPage:auth,secretPage:secret};return{};},call:async()=>snapshot,close:async opts=>calls.push(['close',opts])};}});return {s,calls,vault,setAuth:x=>auth=x,setSecret:x=>secret=x,get forget(){return forget;}};}
async function open(s){const r=await s.handle(42,'open',{thread:'t',url,navigation:true});assert.equal(r.status,200);return {body:r.body,arg:{thread:'t',handle:r.body.handle}};}
test('native profile controller opt-in is owner-bound, remembers only after manual save and safe resume',async()=>{const f=fixture();try{const {body,arg}=await open(f.s);assert(body.nativeProfile);assert.equal(body.profileRemembered,false);assert.equal(f.calls[0][1].owner,42);assert.equal((await f.s.handle(42,'manual_save_session',arg)).status,400);await f.s.handle(42,'takeover',arg);assert.equal((await f.s.handle(43,'manual_save_session',arg)).status,404);f.setAuth(true);assert.equal((await f.s.handle(42,'manual_save_session',arg)).status,409);f.setAuth(false);f.setSecret(true);assert.equal((await f.s.handle(42,'manual_save_session',arg)).status,409);f.setSecret(false);const saved=await f.s.handle(42,'manual_save_session',arg);assert.equal(saved.status,200);assert(saved.body.profileSavePending&&saved.body.profileRemembered);assert.equal((await f.s.handle(42,'resume',arg)).status,200);assert.equal((await f.s.handle(42,'close',arg)).status,200);assert.equal(f.calls.at(-1)[1].persistProfile,true);}finally{await f.s.close();}});
test('native profile defaults to ephemeral before consent; restored consent reuses and forget ends current session',async()=>{let f=fixture();try{const {arg}=await open(f.s);await f.s.handle(42,'close',arg);assert.equal(f.calls.at(-1)[1].persistProfile,false);}finally{await f.s.close();}f=fixture({restored:true});try{const {arg,body}=await open(f.s);assert(body.profileRemembered);await f.s.handle(42,'takeover',arg);const forgotten=await f.s.handle(42,'manual_forget_session',arg);assert.equal(forgotten.status,200);assert(forgotten.body.closed&&forgotten.body.profileForgotten);assert.equal(f.forget,1);assert.equal(f.calls.at(-1)[1].persistProfile,false);assert.equal((await f.s.handle(42,'read',arg)).status,404);}finally{await f.s.close();}});
test('native profile preference stays false when feature not enabled',async()=>{const f=fixture({enabled:false});try{const {body,arg}=await open(f.s);assert.equal(body.nativeProfile,undefined);assert.equal(body.sessionStorage,false);await f.s.handle(42,'takeover',arg);assert.equal((await f.s.handle(42,'manual_save_session',arg)).status,503);}finally{await f.s.close();}});
test('Docker mounts only the owner-specific tmpfs data, not the vault or identity',()=>{if(process.getuid()===0)return;const binding={profile:'/dev/shm/nexus-native-profile-Ab1234/profile',nonce:'a'.repeat(32)},args=['/tmp/nexus-b-egress-qa','nexus-browser-'+'a'.repeat(24),[url.slice(0,-1)],'/dev/shm/nexus-browser-state-Ab123',false,true,{width:360,height:724},2,true];const spec=dockerBrowserSpec(...args,binding);assert(spec.args.includes(`type=bind,source=${binding.profile},target=/native-profile`));assert(spec.args.includes(`NEXUS_BROWSER_NATIVE_PROFILE_CLOSE_NONCE=${binding.nonce}`));assert(spec.args.includes('--network')&&spec.args.includes('none'));assert(!spec.args.some(x=>x.includes('identity.age')||x.includes('profile.tar.age')));assert.throws(()=>dockerBrowserSpec(...args,{...binding,profile:'/home/wiloris/profile'}),/unsafe_native_profile_mount/);});

test('native profile rechecks page at close; a later challenge cannot overwrite authorized state',async()=>{const f=fixture({restored:true});try{const {arg}=await open(f.s);await f.s.handle(42,'takeover',arg);f.setAuth(true);assert.equal((await f.s.handle(42,'manual_close',arg)).status,200);assert.equal(f.calls.at(-1)[1].persistProfile,false);}finally{await f.s.close();}});

test('exact origin boundary blocks independent .co.uk domains, active task is never evicted, and consent persists without re-prompting',async()=>{
 const calls=[];let auth=true,providerRejection=null,pageOrigin='https://bank.co.uk',restored=false;
 const s=createLinuxBrowserService({liveViewerEnabled:true,navigationPermissionsEnabled:true,nativeProfileVault:{},factory:async options=>{
  calls.push(['factory',options.nativeProfile.owner,restored]);
  return {
   liveViewer:{socketPath:'/tmp/neutral'},
   navigationPermission:{pending:()=>null},
   profilePersistence:{restored,forget:async()=>{restored=false;}},
   offered:new Map(),
   human:async(op)=>{if(op==='inspect')return {origin:pageOrigin,authPage:auth||Boolean(providerRejection),secretPage:false,...(providerRejection?{providerRejection}:{})};return {};},
   call:async()=>[{type:'text',text:`### Page\n- Page URL: ${pageOrigin}/home\n- Page Title: App\n### Snapshot r1\n\x60\x60\x60yaml\n- heading "App"\n\x60\x60\x60`}],
   close:async opts=>{calls.push(['close',opts]);if(opts.persistProfile)restored=true;},
  };
 }});
 try{
  // 1. Open hits sign-in page -> hands off to user (ephemeral before explicit consent).
  const first=await s.handle(42,'open',{thread:'chat-1',url:'https://bank.co.uk/',navigation:true});
  assert.equal(first.status,200);assert.equal(first.body.mode,'manual');assert.equal(first.body.profileRemembered,false);
  const arg1={thread:'chat-1',handle:first.body.handle};
  // 2. Reconnect same owner/thread/url returns existing session without creating a duplicate browser.
  const dup=await s.handle(42,'open',{thread:'chat-1',url:'https://bank.co.uk/',navigation:true});
  assert.equal(dup.status,200);assert.equal(dup.body.handle,first.body.handle);
  assert.equal(calls.filter(c=>c[0]==='factory').length,1);
  // 3. Official provider refusal (Google automated browser rejection) is surfaced clearly on resume.
  providerRejection='google_automated_browser_rejected';
  const refused=await s.handle(42,'resume',arg1);
  assert.equal(refused.status,409);assert.equal(refused.body.error,'provider_auth_rejected');assert.equal(refused.body.providerRejection,'google_automated_browser_rejected');
  // 4. Independent .co.uk domain (evil.co.uk) MUST NOT be equated with bank.co.uk on resume!
  providerRejection=null;auth=false;pageOrigin='https://evil.co.uk';
  assert.equal((await s.handle(42,'resume',arg1)).status,409);
  // 5. Return to exact origin bank.co.uk: without explicit consent, profile stays ephemeral; with explicit consent (rememberProfile: true), it opts in.
  pageOrigin='https://bank.co.uk';
  const resumedNoConsent=await s.handle(42,'resume',arg1);
  assert.equal(resumedNoConsent.status,200);assert.equal(resumedNoConsent.body.profileRemembered,false);
  await s.handle(42,'takeover',arg1);
  const resumedWithConsent=await s.handle(42,'resume',{...arg1,rememberProfile:true});
  assert.equal(resumedWithConsent.status,200);assert.equal(resumedWithConsent.body.mode,'agent');assert.equal(resumedWithConsent.body.profileRemembered,true);
  // 6. Active unfinished Task 1 MUST NOT be evicted by a new open from Task 2 (same owner or another owner).
  assert.equal((await s.handle(42,'open',{thread:'chat-2',url:'https://bank.co.uk/',navigation:true})).status,409);
  assert.equal((await s.handle(43,'open',{thread:'chat-other',url:'https://bank.co.uk/',navigation:true})).status,409);
  assert.equal(calls.filter(c=>c[0]==='close').length,0);
  // 7. After Task 1 explicitly closes (committing encrypted profile), Task 2 opens with restored consent automatically (no re-prompting!).
  assert.equal((await s.handle(42,'close',arg1)).status,200);
  assert.equal(calls.find(c=>c[0]==='close')[1].persistProfile,true);
  auth=true;pageOrigin='https://other.example.com';
  const second=await s.handle(42,'open',{thread:'chat-2',url:'https://other.example.com/',navigation:true});
  assert.equal(second.status,200);assert.equal(second.body.mode,'manual');assert.equal(second.body.profileRemembered,true);
  auth=false;
  const secondResumed=await s.handle(42,'resume',{thread:'chat-2',handle:second.body.handle});
  assert.equal(secondResumed.status,200);assert.equal(secondResumed.body.profileRemembered,true);
  assert.equal((await s.handle(42,'close',{thread:'chat-2',handle:second.body.handle})).status,200);
  assert.equal(calls.at(-1)[1].persistProfile,true);
 }finally{await s.close();}
});
