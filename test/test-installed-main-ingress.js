import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {dirname,resolve} from 'node:path';

const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const bundle=resolve(root,'dist/interaction-host.bundle.mjs');

test('restricted installed host bundle contains protected native main ingress without legacy shell',async()=>{
    const code=await readFile(bundle,'utf8');
    assert.ok(code.includes('startInheritedMainIngress'),
        'the installed fixed host must actually contain the main ingress, not only scoped fixture');
    assert.ok(code.includes('createIssuedLegacyMcpTransport'),
        'the restricted host must proxy the real separately issued ordinary MCP stream');
    assert.ok(code.includes('RDesktopCommander.MainLease'),
        'persistent ownership and fixed native local-pipe namespace must be baked in');
    assert.ok(!code.includes('function executeCommandTool'),
        'the privileged restricted bundle must never embed ordinary shell execution handlers');
});

test('installed main ingress cannot start from a console flag without SCM PKI and native descriptors',
    {skip:process.platform!=='win32',timeout:10000},async()=>{
    const child=spawn(process.execPath,[bundle,'--issued-main'],{
        cwd:root,env:{SystemRoot:process.env.SystemRoot??'C:\\Windows',
            PATH:process.env.PATH??''},stdio:['pipe','pipe','pipe'],windowsHide:true,
    });
    let output='';
    child.stderr.on('data',bytes=>{output+=bytes.toString()});
    const [exit]=await new Promise((resolve,reject)=>{
        child.once('error',reject);
        child.once('exit',(code,signal)=>resolve([code,signal]));
    });
    assert.equal(exit,1);
    assert.match(output,/E_INTERACTION_HOST_STARTUP_OR_SHUTDOWN/,
        'a CLI option cannot create an operator grant or start a tunnel');
});
