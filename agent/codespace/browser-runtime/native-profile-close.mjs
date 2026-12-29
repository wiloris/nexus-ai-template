// A controller-generated nonce binds the clean-close receipt to exactly one
// isolated runtime invocation. Only the trusted bridge writes it after Chromium
// closes; the controller reads it after Docker confirms the container is gone.
import fs from 'node:fs/promises';import {constants} from 'node:fs';import path from 'node:path';
const NONCE=/^[a-f0-9]{32}$/;const NAME='native-profile-closed';
function file(dir,nonce){if(!path.isAbsolute(dir)||!NONCE.test(nonce||''))throw Error('native_profile_receipt_invalid');return path.join(dir,NAME);}
export async function writeProfileCloseReceipt(dir,nonce){const p=file(dir,nonce);await fs.writeFile(p,nonce,{mode:0o600,flag:'wx'});}
export async function verifyProfileCloseReceipt(dir,nonce){let h;try{h=await fs.open(file(dir,nonce),constants.O_RDONLY|constants.O_NOFOLLOW);const s=await h.stat();if(!s.isFile()||s.uid!==process.getuid()||s.nlink!==1||(s.mode&0o077)!==0||s.size!==32)return false;return (await h.readFile('utf8'))===nonce;}catch{return false;}finally{await h?.close();}}
