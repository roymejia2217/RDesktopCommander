// Nonrelease kernel/SDK composition fixture. No desktop effects or grants
// are inferred from the fixture's synthetic reply.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { Agent, fetch } from 'undici';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { startInheritedMainIngress, startPersistentInheritedMainIngress } from '../../dist/security/inherited-main-ingress.js';
import { makeFixturePki, requestFixtureEndpoint } from '../security/support/t011-pinned-mcp-https.mjs';

const root=process.env.JDC_T011_RELAY_PKI;
assert.ok(root);
const mode=process.argv[2];
if(mode==='--prepare'){
    await makeFixturePki(root);
}else{
    const read=name=>readFile(join(root,name));
    const pki={
        ca:await read('ca.pem'),
        server:{cert:await read('server.pem'),key:await read('server.key')},
        host:{cert:await read('host.pem')},
    };
    const port=Number(process.argv[3]);
    assert.ok(Number.isInteger(port)&&port>=1024&&port<=65535);
    if(mode==='--host'||mode==='--host-persistent'){
        // stdout is the ordinary duplex MCP handle, never a log destination.
        const signal=new AbortController();
        const start=mode==='--host-persistent'?startPersistentInheritedMainIngress:startInheritedMainIngress;
        const owner=await start(pki,port,signal.signal);
        try{await owner.closed;}
        finally{signal.abort();await owner.close();}
    }else if(mode==='--connect'||mode==='--connect-persistent'){
        const agent=new Agent({connect:{ca:pki.ca,cert:pki.host.cert,key:await read('host.key')}});
        const client=new Client({name:'rdc-inherited-main-sdk-proof',version:'1'});
        const control=createInterface({input:process.stdin,crlfDelay:Infinity});
        const commands=control[Symbol.asyncIterator]();
        const act={snapshotId:'a'.repeat(32),elementId:'e1',kind:'invoke'};
        const scoped=()=>client.callTool({name:'computer_interact',arguments:act});
        const probe=challenge=>client.callTool({name:'tunnel_probe',arguments:{challenge}});
        try{
            assert.equal(await requestFixtureEndpoint(port,pki.ca,{cert:await read('wrong.pem'),key:await read('wrong.key')}),403);
            await assert.rejects(requestFixtureEndpoint(port,pki.ca));
            await client.connect(new StreamableHTTPClientTransport(
                new URL('https://127.0.0.1:'+port+'/mcp'),
                {fetch:(url,options)=>fetch(url,{...options,dispatcher:agent})},
            ));
            const names=(await client.listTools()).tools.map(t=>t.name);
            for(const name of ['tunnel_probe','start_process','read_file','computer_inspect_scoped','computer_interact']){
                assert.ok(names.includes(name),name);
            }
            assert.equal(new Set(names).size,names.length);
            const original=await probe('a'.repeat(32));
            assert.equal(original.structuredContent.challenge,'a'.repeat(32));
            for(let i=0;i<(mode==='--connect-persistent'?2:1);i++){
                assert.equal((await scoped()).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
                console.log('PRECONSENT_DENIED');
                assert.equal((await commands.next()).value,'GRANT');
                assert.deepEqual((await scoped()).structuredContent,{status:'applied'});
                console.log('ACTION_REPLIED');
                assert.equal((await commands.next()).value,'REVOKED');
                // The native owner has already disconnected the actual kernel
                // instance. A call racing JS EOF observation can report unknown,
                // but must not report applied. Never repeat a mutation to check.
                const terminal=await scoped();
                assert.ok(['E_COMPUTER_AUTHORITY_UNAVAILABLE','E_COMPUTER_OUTCOME_UNKNOWN'].includes(terminal.structuredContent.error.code));
                const check=await client.callTool({name:'computer_inspect_scoped',arguments:{action:'snapshot',includeScreenshot:false}});
                assert.equal(check.structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
                const challenge=(i===0?'b':'c').repeat(32);
                const next=await probe(challenge);
                assert.equal(next.structuredContent.challenge,challenge);
                assert.equal(next.structuredContent.runtimeInstanceId,original.structuredContent.runtimeInstanceId);
                console.log('ORDINARY_SURVIVED');
            }
        }finally{
            control.close();
            await client.close().catch(()=>{});
            await agent.destroy();
        }
    }else throw Error('invalid fixture mode');
}
