// Disposable first-party QA origin. Never connects to an actual network host.
import {randomBytes} from 'node:crypto';
export const FIXTURE_ORIGIN = 'http://nexus-qa.invalid';
export const FIXTURE_PROJECTS = new Set(['Mayak','Маяк']);
const maxRecords=32;
const page=(title,body,refresh=false)=>`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>${refresh?'<meta http-equiv="refresh" content="2">':''}</head><body><main><h1>${title}</h1>${body}</main></body></html>`;
function html(res,code,content){res.writeHead(code,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",'X-Content-Type-Options':'nosniff'});res.end(content);}
export function createDraftFixtureStore(){
 const records=new Map();const loginTokens=new Map();
 function prune(){for(const [id,r] of records)if(Date.now()-r.createdAt>10*60*1000)records.delete(id);}
 return {
  create(owner,thread){
   prune();const id=owner+':'+thread;
   if(records.size>=maxRecords&&!records.has(id))throw Error('fixture_capacity');
   const r=records.get(id)||{owner,thread,createdAt:Date.now(),draft:null,released:false,submissions:0};
   records.set(id,r);
   return {
    observedReference(snapshot){return r.released&&r.draft&&snapshot.includes(r.draft.reference)?r.draft.reference:null;},
    async waitForRelease(ms=22000){const until=Date.now()+ms;while(r.draft&&!r.released&&Date.now()<until)await new Promise(resolve=>setTimeout(resolve,200));},
    async handle(req,res){
     let u;try{u=new URL(req.url);}catch{return html(res,403,page('Denied','Invalid request'));}
     if(u.origin!==FIXTURE_ORIGIN||u.username||u.password||u.search||u.hash)return html(res,403,page('Denied','Invalid request'));
     if(req.method==='GET'){
      if(u.pathname==='/')return html(res,200,page('Nexus QA directory','<p>Disposable workspace. No real submission or credentials.</p><nav><a href="/reference">Reference library</a> | <a href="/requests">Project intake</a> | <a href="/session/signin">Secure sign-in fixture</a></nav>'));
      if(u.pathname==='/session/signin'){const token=loginTokens.get(owner);if(token&&String(req.headers.cookie||'').split(';').some(c=>c.trim()==='nexus_session_qa='+token)){res.writeHead(303,{'Location':FIXTURE_ORIGIN+'/session/home','Cache-Control':'no-store'});return res.end();}return html(res,200,page('Secure sign-in fixture','<p>Disposable test only: use fixture-user and fixture-only, never a real login.</p><form method="post" action="/session/login"><label>Username <input name="username" autocomplete="username"></label><label>Password <input type="password" name="password" autocomplete="current-password"></label><button>Sign in</button></form>'));}
      if(u.pathname==='/session/home'){const token=loginTokens.get(owner);const signed=Boolean(token)&&String(req.headers.cookie||'').split(';').some(c=>c.trim()==='nexus_session_qa='+token);return html(res,signed?200:401,page(signed?'Signed in fixture':'Signed out fixture',signed?'<p>Authenticated demo session. No secret is displayed.</p>':'<a href="/session/signin">Sign in</a>'));}
      if(u.pathname==='/reference')return html(res,200,page('Reference library','<p>No open tasks here.</p><a href="/">Directory</a>'));
      if(u.pathname==='/requests')return html(res,200,page('Project intake','<p>Prepare a test request without submitting it.</p><a href="/draft/new">Create draft</a>'));
      if(u.pathname==='/draft/new')return html(res,200,page('Request details','<form method="post" action="/draft/save"><label>Project name <input name="project" aria-label="Project name" maxlength="24" required></label><p>Draft only, no final submission.</p><button type="submit">Save draft</button></form>'));
      if(u.pathname==='/draft/result'&&r.draft)return html(res,200,page('Draft saved',r.released?`<p>Verified draft reference: <strong>${r.draft.reference}</strong></p><p>Project: ${r.draft.project}; status: DRAFT. No submission.</p>`:'<p>Draft saved. Reference pending. Read the page again after verification.</p>',!r.released));
     }
     if(req.method==='POST'&&u.pathname==='/session/login'){if(String(req.headers['content-type']||'').split(';')[0]!=='application/x-www-form-urlencoded')return html(res,415,page('Denied','Unsupported form'));let body='';for await(const chunk of req){body+=chunk;if(Buffer.byteLength(body)>256)return html(res,413,page('Denied','Input too large'));}const p=new URLSearchParams(body);if(p.get('username')!=='fixture-user'||p.get('password')!=='fixture-only'||[...p.keys()].length!==2)return html(res,403,page('Denied','Only synthetic credentials allowed'));const token=randomBytes(16).toString('hex');if(loginTokens.size>=maxRecords&&!loginTokens.has(owner))return html(res,503,page('Denied','Fixture capacity'));loginTokens.set(owner,token);res.writeHead(303,{'Location':FIXTURE_ORIGIN+'/session/home','Set-Cookie':'nexus_session_qa='+token+'; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600','Cache-Control':'no-store'});return res.end();}
     if(req.method==='POST'&&u.pathname==='/draft/save'){
      if(String(req.headers['content-type']||'').split(';')[0]!=='application/x-www-form-urlencoded')return html(res,415,page('Denied','Unsupported form'));
      let body='';for await(const chunk of req){body+=chunk;if(Buffer.byteLength(body)>256)return html(res,413,page('Denied','Input too large'));}
      const p=new URLSearchParams(body);const project=p.get('project');
      if([...p.keys()].length!==1||!FIXTURE_PROJECTS.has(project))return html(res,422,page('Invalid project','Only the disposable Mayak test project is allowed.'));
      if(!r.draft)r.draft={project,reference:'QA-'+randomBytes(6).toString('hex').toUpperCase()};
      else if(r.draft.project!==project)return html(res,409,page('Draft conflict','A different draft already exists.'));
      res.writeHead(303,{'Location':FIXTURE_ORIGIN+'/draft/result','Cache-Control':'no-store'});return res.end();
     }
     return html(res,404,page('Not found','No final submission endpoint exists.'));
    }
   };
  },
  status(owner){prune();return [...records.values()].filter(r=>r.owner===owner).map(r=>({thread:r.thread,createdAt:r.createdAt,draftCount:r.draft?1:0,project:r.draft?.project??null,reference:r.released?r.draft?.reference:null,released:r.released,submissions:r.submissions}));},
  release(owner,thread){prune();const r=records.get(owner+':'+thread);if(!r?.draft)return false;r.released=true;return true;}
 };
}
