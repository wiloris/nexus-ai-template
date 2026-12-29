import fs from 'node:fs/promises';import {fileURLToPath} from 'node:url';import {OpenCode} from '@opencode/client';
const base=import.meta.url;
for(const pkg of ['@opencode/client','@opencode/cli-linux-x64']){
 const meta=JSON.parse(await fs.readFile(new URL('./node_modules/'+pkg+'/package.json',base),'utf8'));
 if(meta.version!=='2.6.7')throw Error('v2_pinned_runtime_package_mismatch');
}
export const binPath=await fs.realpath(fileURLToPath(new URL('./node_modules/@opencode/cli-linux-x64/bin/opencode',base)));
export const makeClient=options=>OpenCode.make(options);
