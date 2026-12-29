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
        const ack=once(nativeOut,'data');
        nativeIn.write(Buffer.from('G'));
        assert.equal(await lease.admission,'admitted');
        assert.deepEqual((await ack)[0],Buffer.from('A'));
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

test('official MCP remote STOP closes the authenticated issued native byte stream and preserves ordinary tools',{timeout:5000},async()=>{
    await withIngress(async({ingress,client,owner,nativeIn,nativeOut})=>{
        const ready=once(nativeOut,'data');
        const lease=attachIssuedNativeLease(ingress,nativeIn,nativeOut,owner.signal);
        assert.deepEqual((await ready)[0],Buffer.from('R'));
        const ack=once(nativeOut,'data');
        nativeIn.write(Buffer.from('G'));
        assert.equal(await lease.admission,'admitted');
        assert.deepEqual((await ack)[0],Buffer.from('A'));
        // No UIA frame is emitted by STOP; native shutdown must be confirmed
        // by the exact pinned stream owner, not a simulated callback.
        const stopped=await client.callTool({name:'computer_session_stop',arguments:{}});
        assert.equal(stopped.isError,undefined);
        assert.equal(stopped.structuredContent.status,'stopped');
        await lease.closed;
        assert.equal(nativeIn.destroyed,true,'the issued native read handle must be retired');
        assert.equal(nativeOut.destroyed,true,'the issued native write handle must be retired');
        assert.equal((await call(client,'computer_interact',act)).structuredContent.error.code,
            'E_COMPUTER_AUTHORITY_UNAVAILABLE');
        assert.equal((await client.callTool({name:'computer_session_stop'})).structuredContent.status,'notActive');
        assert.equal((await call(client,'tunnel_probe',{challenge:'d'.repeat(32)})).structuredContent.challenge,
            'd'.repeat(32),'the independently issued ordinary MCP stream remains live');
        assert.throws(()=>attachIssuedNativeLease(ingress,nativeIn,nativeOut,owner.signal),
            /E_MAIN_NATIVE_CHANNEL/,'the retired native stream can never be replayed');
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


test('independent fresh native channel can be admitted only after prior retirement',{timeout:5000},async()=>{
    await withIngress(async({ingress,client,owner,nativeIn,nativeOut})=>{
        const ready=once(nativeOut,'data');
        const first=attachIssuedNativeLease(ingress,nativeIn,nativeOut,owner.signal);
        await ready;
        const ack=once(nativeOut,'data');
        nativeIn.write(Buffer.from('G'));
        await ack;
        assert.equal(await first.admission,'admitted');
        const in2=new PassThrough(),out2=new PassThrough();
        const ready2=once(out2,'data');
        const second=attachIssuedNativeLease(ingress,in2,out2,owner.signal);
        await ready2;
        in2.write(Buffer.from('G'));
        assert.equal(await second.admission,'denied');
        await second.closed;
        // Failed admission must not retire an already active owner.
        const frame=once(nativeOut,'data');
        const action=call(client,'computer_interact',act);
        assert.equal(JSON.parse((await frame)[0].subarray(4)).method,'act');
        const bytes=Buffer.from('{"status":"applied"}');
        const header=Buffer.alloc(4);header.writeUInt32BE(bytes.length);
        nativeIn.write(Buffer.concat([header,bytes]));
        assert.equal((await action).structuredContent.status,'applied');
        await first.close();
        await ingress.revoke();
        const in3=new PassThrough(),out3=new PassThrough();
        const ready3=once(out3,'data');
        const third=attachIssuedNativeLease(ingress,in3,out3,owner.signal);
        try{
            await ready3;
            const ack3=once(out3,'data');
            in3.write(Buffer.from('G'));
            assert.equal(await third.admission,'admitted');
            assert.deepEqual((await ack3)[0],Buffer.from('A'));
        }finally{await third.close();}
    });
});


test('persistent native owner control requires fresh authenticated channels and preserves ordinary MCP across two grants', {timeout:15000,skip:process.platform!=='win32'}, async()=>{
    const {createServer}=await import('node:net');
    const {randomBytes}=await import('node:crypto');
    const {startIssuedMainLeaseControl}=await import('../dist/security/inherited-main-ingress.js');
    await withIngress(async({ingress,client,owner,nativeIn,nativeOut})=>{
        const ready=once(nativeOut,'data');
        const control=startIssuedMainLeaseControl(ingress,nativeIn,nativeOut,owner.signal);
        assert.deepEqual((await ready)[0],Buffer.from('R'));
        try{
            for(let i=0;i<2;i++){
                const id=randomBytes(16), proof=randomBytes(32);
                const name=String.raw`\\.\pipe\RDesktopCommander.MainLease.v1.${id.toString('hex')}`;
                const listener=createServer();
                const accepted=once(listener,'connection');
                listener.listen(name);
                await once(listener,'listening');
                let peer;
                try{
                    nativeIn.write(Buffer.concat([Buffer.from('I'),id,proof]));
                    [peer]=await accepted;
                    const hello=once(peer,'data');
                    assert.deepEqual((await hello)[0],Buffer.from('H'));
                    const grantReady=once(peer,'data');
                    peer.write(proof);
                    assert.deepEqual((await grantReady)[0],Buffer.from('R'));
                    assert.equal((await call(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
                    const ack=once(peer,'data');
                    peer.write('G');
                    assert.deepEqual((await ack)[0],Buffer.from('A'));
                    const framed=once(peer,'data');
                    const action=call(client,'computer_interact',act);
                    const bytes=(await framed)[0];
                    assert.deepEqual(JSON.parse(bytes.subarray(4)),{method:'act',...act});
                    const reply=Buffer.from('{"status":"applied"}'),header=Buffer.alloc(4);
                    header.writeUInt32BE(reply.length);
                    peer.write(Buffer.concat([header,reply]));
                    assert.deepEqual((await action).structuredContent,{status:'applied'});
                    const retired=once(nativeOut,'data');
                    if (i === 0) {
                        // Remote STOP must retire precisely this independently
                        // issued channel, not the ordinary MCP child or the
                        // persistent native owner control. A subsequent offer
                        // is therefore eligible only after the native T receipt.
                        const stop=await call(client,'computer_session_stop',{});
                        assert.equal(stop.structuredContent.status,'stopped');
                    } else {
                        // The independent native peer may also end a session.
                        peer.destroy();
                    }
                    assert.deepEqual((await retired)[0],Buffer.concat([Buffer.from('T'),id]));
                    assert.equal((await call(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
                    assert.equal((await call(client,'tunnel_probe',{challenge:'c'.repeat(32)})).structuredContent.challenge,'c'.repeat(32));
                }finally{
                    peer?.destroy();
                    await new Promise(resolve=>listener.close(resolve));
                }
            }
        }finally{await control.close();}
    });
});


test('persistent owner rejects a false server proof and retires the control without granting', {timeout:10000,skip:process.platform!=='win32'}, async()=>{
    const {createServer}=await import('node:net');
    const {randomBytes}=await import('node:crypto');
    const {startIssuedMainLeaseControl}=await import('../dist/security/inherited-main-ingress.js');
    await withIngress(async({ingress,client,owner,nativeIn,nativeOut})=>{
        const id=randomBytes(16), proof=randomBytes(32);
        const name='\\\\.\\pipe\\RDesktopCommander.MainLease.v1.'+id.toString('hex');
        const listener=createServer();
        const accepted=once(listener,'connection');
        listener.listen(name);
        await once(listener,'listening');
        let peer;
        const ready=once(nativeOut,'data');
        const control=startIssuedMainLeaseControl(ingress,nativeIn,nativeOut,owner.signal);
        try{
            await ready;
            nativeIn.write(Buffer.concat([Buffer.from('I'),id,proof]));
            [peer]=await accepted;
            assert.deepEqual((await once(peer,'data'))[0],Buffer.from('H'));
            const counterfeit=Buffer.from(proof);counterfeit[0]^=1;
            peer.write(counterfeit);
            await assert.rejects(control.closed,/E_MAIN_NATIVE_CONTROL/);
            assert.equal((await call(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
            assert.equal(nativeIn.destroyed,true);
            assert.equal(nativeOut.destroyed,true);
        }finally{
            await control.close();
            peer?.destroy();
            await new Promise(resolve=>listener.close(resolve));
        }
    });
});

test('persistent owner retires on overlapping offer or control loss during active lease', {timeout:15000,skip:process.platform!=='win32'}, async()=>{
    const {createServer}=await import('node:net');
    const {randomBytes}=await import('node:crypto');
    const {startIssuedMainLeaseControl}=await import('../dist/security/inherited-main-ingress.js');
    for(const mode of ['overlap','loss','replay']){
        await withIngress(async({ingress,client,owner,nativeIn,nativeOut})=>{
            const id=randomBytes(16),proof=randomBytes(32);
            const offer=Buffer.concat([Buffer.from('I'),id,proof]);
            const listener=createServer();
            const accepted=once(listener,'connection');
            listener.listen('\\\\.\\pipe\\RDesktopCommander.MainLease.v1.'+id.toString('hex'));
            await once(listener,'listening');
            let peer;
            const ready=once(nativeOut,'data');
            const control=startIssuedMainLeaseControl(ingress,nativeIn,nativeOut,owner.signal);
            try{
                await ready;
                nativeIn.write(Buffer.from(offer));
                [peer]=await accepted;
                assert.deepEqual((await once(peer,'data'))[0],Buffer.from('H'));
                const r=once(peer,'data');peer.write(proof);assert.deepEqual((await r)[0],Buffer.from('R'));
                const a=once(peer,'data');peer.write('G');assert.deepEqual((await a)[0],Buffer.from('A'));
                if(mode==='overlap'){
                    nativeIn.write(Buffer.concat([Buffer.from('I'),randomBytes(16),randomBytes(32)]));
                }else if(mode==='loss'){
                    nativeIn.end();
                }else{
                    const retired=once(nativeOut,'data');peer.destroy();
                    assert.deepEqual((await retired)[0],Buffer.concat([Buffer.from('T'),id]));
                    nativeIn.write(Buffer.from(offer));
                }
                await assert.rejects(control.closed,/E_MAIN_NATIVE_CONTROL/);
                assert.equal((await call(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
            }finally{
                await control.close();
                peer?.destroy();
                await new Promise(resolve=>listener.close(resolve));
            }
        });
    }
});
