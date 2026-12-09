import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { once } from 'node:events';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { createProtectedMainIngress } from '../dist/security/protected-main-ingress.js';
import { attachIssuedNativeLease } from '../dist/security/inherited-main-ingress.js';

const act = { snapshotId:'a'.repeat(32), elementId:'e1', kind:'invoke' };
const call = (client,name,args) => client.callTool({name,arguments:args});
async function withIngress(exercise) {
    const ordinary = new Server({name:'desktop-commander',version:'1'}, {capabilities:{tools:{}}});
    ordinary.setRequestHandler(ListToolsRequestSchema, async () => ({
        tools:[{name:'tunnel_probe',inputSchema:{type:'object'}}],
    }));
    ordinary.setRequestHandler(CallToolRequestSchema, async request => ({
        content:[{type:'text',text:'ordinary'}],structuredContent:{challenge:request.params.arguments?.challenge},
    }));
    const [a,b] = InMemoryTransport.createLinkedPair();
    const owner = new AbortController();
    const nativeIn = new PassThrough(), nativeOut = new PassThrough();
    const ingress = await (async()=>{await ordinary.connect(a);return createProtectedMainIngress(b,owner.signal)})();
    const frontend = ingress.createServer();
    const [c,d] = InMemoryTransport.createLinkedPair();
    const client = new Client({name:'rdc-inherited-main-fixture',version:'1'});
    try {
        await frontend.connect(c); await client.connect(d);
        await exercise({ingress,client,owner,nativeIn,nativeOut});
    } finally {
        owner.abort();
        await ingress.close();
        nativeIn.destroy();nativeOut.destroy();
        await client.close();await frontend.close();await ordinary.close();
    }
}

test('native lease waits for owner release and revocation preserves the same ordinary process', {timeout:5000}, async()=>{
    await withIngress(async({ingress,client,owner,nativeIn,nativeOut})=>{
        const ready=once(nativeOut,'data');
        const lease=attachIssuedNativeLease(ingress,nativeIn,nativeOut,owner.signal);
        assert.deepEqual((await ready)[0],Buffer.from('R'));
        const denied=await call(client,'computer_interact',act);
        assert.equal(denied.structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
        nativeIn.write(Buffer.from('G'));
        assert.equal(await lease.admission,'admitted');
        const request=once(nativeOut,'data');
        const action=call(client,'computer_interact',act);
        const frame=(await request)[0];
        assert.deepEqual(JSON.parse(frame.subarray(4)),{method:'act',...act});
        const reply=Buffer.from('{"status":"applied"}');
        const header=Buffer.alloc(4);header.writeUInt32BE(reply.length);
        nativeIn.write(Buffer.concat([header,reply]));
        assert.deepEqual((await action).structuredContent,{status:'applied'});
        nativeIn.end();
        await lease.closed;
        assert.equal((await call(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
        assert.equal((await call(client,'tunnel_probe',{challenge:'b'.repeat(32)})).structuredContent.challenge,'b'.repeat(32));
        // The same retired byte stream can never be used to grant again.
        assert.throws(()=>attachIssuedNativeLease(ingress,nativeIn,nativeOut,owner.signal),/E_MAIN_NATIVE_CHANNEL/);
    });
});

test('bad native admission bytes and idle native disconnect deny without retiring ordinary tools',{timeout:5000},async()=>{
    for(const payload of ['X','GG','Ggarbage',null]){
        await withIngress(async({ingress,client,owner,nativeIn,nativeOut})=>{
            const ready=once(nativeOut,'data');
            const lease=attachIssuedNativeLease(ingress,nativeIn,nativeOut,owner.signal);
            assert.deepEqual((await ready)[0],Buffer.from('R'));
            if(payload===null)nativeIn.end();else nativeIn.write(Buffer.from(payload));
            assert.equal(await lease.admission,'denied');
            await lease.closed;
            assert.equal((await call(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
            assert.equal((await call(client,'tunnel_probe',{challenge:'c'.repeat(32)})).structuredContent.challenge,'c'.repeat(32));
        });
    }
});

test('independent owner cancellation retires a pending native channel without granting',{timeout:5000},async()=>{
    await withIngress(async({ingress,owner,nativeIn,nativeOut})=>{
        const ready=once(nativeOut,'data');
        const lease=attachIssuedNativeLease(ingress,nativeIn,nativeOut,owner.signal);
        await ready;
        owner.abort();
        assert.equal(await lease.admission,'denied');
        await lease.closed;
        assert.equal(nativeIn.destroyed,true);
        assert.equal(nativeOut.destroyed,true);
    });
});
