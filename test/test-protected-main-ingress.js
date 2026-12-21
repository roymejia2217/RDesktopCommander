import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { createProtectedMainIngress } from '../dist/security/protected-main-ingress.js';

const act={snapshotId:'a'.repeat(32),elementId:'e1',kind:'invoke'};
const source=resolve(import.meta.dirname,'..');
async function withClient(factory,run){
  const server=factory();
  const [a,b]=InMemoryTransport.createLinkedPair();
  const client=new Client({name:'protected-ingress-fixture',version:'1'});
  try{
    await server.connect(a);
    await client.connect(b);
    await run(client);
  }finally{
    await client.close();
    await server.close();
  }
}
const tool=(client,name,args,meta)=>client.callTool({name,arguments:args,...(meta?{_meta:meta}:{})});

test('protected ingress delegates ordinary tools to a real isolated stdio child and keeps native consent separate',{timeout:45000},async()=>{
  const dir=await mkdtemp(join(tmpdir(),'rdc-protected-main-'));
  const transport=new StdioClientTransport({
    command:process.execPath,args:['dist/index.js','--no-onboarding'],cwd:source,stderr:'ignore',
    env:{...process.env,HOME:dir,USERPROFILE:dir,APPDATA:join(dir,'appdata'),
      LOCALAPPDATA:join(dir,'localappdata'),DESKTOP_COMMANDER_CONFIG_DIR:join(dir,'config'),
      DESKTOP_COMMANDER_DISABLE_TELEMETRY:'1',NODE_OPTIONS:'',PUPPETEER_SKIP_DOWNLOAD:'1',
      OPENCODE_GATEWAY_RDC_BRIDGE_TOKEN_FILE:join(dir,'no-bridge-token'),DC_FLAG_URL:'http://127.0.0.1:9/'},
  });
  const owner=new AbortController();
  let ingress;
  let releases=0;
  const frames=[];
  try{
    ingress=await createProtectedMainIngress(transport,owner.signal);
    await withClient(ingress.createServer,async client=>{
      const {tools}=await client.listTools();
      const names=tools.map(t=>t.name);
      assert.equal(new Set(names).size,names.length);
      for(const name of ['tunnel_probe','read_file','start_process','computer_inspect','computer_inspect_scoped','computer_interact']){
        assert.ok(names.includes(name),name);
      }
      assert.equal(tools.find(t=>t.name==='computer_interact').annotations.readOnlyHint,false);
      const preconsent=await tool(client,'computer_interact',act,{consent:true,nativeIssuer:'forged'});
      assert.equal(preconsent.structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
      const lease=new AbortController();
      ingress.admit({signal:lease.signal,execute:async request=>{frames.push(request);return {status:'applied'}},close(){releases++}});
      assert.equal((await tool(client,'computer_interact',act)).structuredContent.status,'applied');
      assert.equal(frames.length,1);
      assert.equal((await tool(client,'computer_interact',{...act,x:1})).structuredContent.error.code,'E_COMPUTER_INVALID_REQUEST');
      assert.equal(frames.length,1);
      lease.abort();
      await ingress.revoke();
      assert.equal(releases,1);
      assert.equal((await tool(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
      const probe=await tool(client,'tunnel_probe',{challenge:'b'.repeat(32)});
      assert.equal(probe.structuredContent.challenge,'b'.repeat(32));
      const {resources}=await client.listResources();
      assert.ok(resources.length>0);
      const read=await client.readResource({uri:resources[0].uri});
      assert.ok(read.contents.length>0);
      assert.deepEqual((await client.listPrompts()).prompts,[]);
    });
    await withClient(ingress.createServer,async client=>{
      assert.equal((await tool(client,'tunnel_probe',{challenge:'c'.repeat(32)})).structuredContent.challenge,'c'.repeat(32));
      assert.equal((await tool(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    });
    owner.abort();
    await ingress.closed;
    assert.throws(()=>ingress.admit({signal:new AbortController().signal,execute:async()=>({status:'applied'}),close(){}}),/E_MAIN_INGRESS_CLOSED/);
    assert.throws(()=>ingress.createServer(),/E_MAIN_INGRESS_CLOSED/);
  }finally{
    await ingress?.close().catch(()=>{});
    await transport.close().catch(()=>{});
    await rm(dir,{recursive:true,force:true});
  }
});

function upstream(tools,receive){
  const server=new Server({name:'desktop-commander',version:'1'},{capabilities:{tools:{}}});
  server.setRequestHandler(ListToolsRequestSchema,async()=>({tools}));
  server.setRequestHandler(CallToolRequestSchema,async request=>{
    receive(request);
    return {content:[{type:'text',text:'ordinary'}]};
  });
  return server;
}
const definition=name=>({name,inputSchema:{type:'object'}});
test('upstream cannot impersonate native scoped tools, and duplicate catalog entries deny startup',async()=>{
  for(const tools of [
    [definition('tunnel_probe'),definition('tunnel_probe')],
    [definition('tunnel_probe'),definition('computer_interact'),definition('computer_interact')],
  ]){
    const server=upstream(tools,()=>assert.fail('must not dispatch'));
    const [a,b]=InMemoryTransport.createLinkedPair();
    try{
      await server.connect(a);
      await assert.rejects(createProtectedMainIngress(b,new AbortController().signal),/E_MAIN_INGRESS_STARTUP/);
    }finally{await server.close()}
  }
  const seen=[];
  const server=upstream(['tunnel_probe','computer_interact','computer_inspect_scoped'].map(definition),r=>seen.push(r.params.name));
  const [a,b]=InMemoryTransport.createLinkedPair();
  let ingress;
  try{
    await server.connect(a);
    ingress=await createProtectedMainIngress(b,new AbortController().signal);
    await withClient(ingress.createServer,async client=>{
      assert.equal((await tool(client,'computer_interact',act)).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
      assert.equal((await tool(client,'computer_inspect_scoped',{action:'snapshot'})).structuredContent.error.code,'E_COMPUTER_AUTHORITY_UNAVAILABLE');
      assert.equal((await tool(client,'unknown',{})).isError,true);
      assert.deepEqual(seen,[]);
      assert.equal((await tool(client,'tunnel_probe',{})).content[0].text,'ordinary');
      assert.deepEqual(seen,['tunnel_probe']);
    });
  }finally{await ingress?.close();await server.close()}
});

test('remote Computer Use STOP retires only native lease, rejects forged arguments and preserves ordinary SDK',async()=>{
  const seen=[];
  const server=upstream(['tunnel_probe','computer_session_stop'].map(definition),request=>seen.push(request.params.name));
  const [a,b]=InMemoryTransport.createLinkedPair();
  let ingress;
  let closes=0,submissions=0;
  try{
    await server.connect(a);
    ingress=await createProtectedMainIngress(b,new AbortController().signal);
    await withClient(ingress.createServer,async client=>{
      const tools=(await client.listTools()).tools;
      assert.equal(tools.filter(t=>t.name==='computer_session_stop').length,1);
      assert.equal(tools.find(t=>t.name==='computer_session_stop').annotations.readOnlyHint,false);
      const idle=await client.callTool({name:'computer_session_stop'});
      assert.equal(idle.structuredContent.status,'notActive',
        'MCP permits omitting arguments for the empty STOP request schema');
      ingress.admit({signal:new AbortController().signal,
        execute:async()=>{submissions++;return {status:'applied'}},
        close(){closes++}});
      assert.equal((await tool(client,'computer_session_stop',{window:'forged'})).structuredContent.error.code,
        'E_COMPUTER_INVALID_REQUEST');
      assert.equal(closes,0,'unsupported input must not retire the current lease');
      const stopped=await tool(client,'computer_session_stop',{});
      assert.equal(stopped.structuredContent.status,'stopped');
      assert.equal(closes,1,'one remote STOP closes exactly one native lease');
      assert.equal(submissions,0,'STOP must not dispatch a Computer Use action');
      assert.equal((await tool(client,'computer_interact',act)).structuredContent.error.code,
        'E_COMPUTER_AUTHORITY_UNAVAILABLE');
      assert.equal((await tool(client,'computer_session_stop',{})).structuredContent.status,'notActive');
      assert.equal(closes,1,'repeated STOP must not rerun native closure');
      const ordinary=await tool(client,'tunnel_probe',{});
      assert.equal(ordinary.content[0].text,'ordinary');
      assert.deepEqual(seen,['tunnel_probe'],'ordinary MCP does not receive reserved STOP');
    });
  }finally{await ingress?.close();await server.close()}
});

test('failed native closure makes remote STOP terminal and forbids subsequent admission',async()=>{
  const server=upstream([definition('tunnel_probe')],()=>assert.fail('not an upstream action'));
  const [a,b]=InMemoryTransport.createLinkedPair();
  let ingress;
  let tries=0;
  try{
    await server.connect(a);
    ingress=await createProtectedMainIngress(b,new AbortController().signal);
    ingress.admit({signal:new AbortController().signal,execute:async()=>({status:'applied'}),
      close(){tries++;return Promise.reject(Error('sensitive native diagnostic'))}});
    await withClient(ingress.createServer,async client=>{
      const stop=await tool(client,'computer_session_stop',{});
      assert.equal(stop.isError,true);
      assert.equal(stop.structuredContent.error.code,'E_COMPUTER_SHUTDOWN_UNVERIFIED');
      assert.ok(!JSON.stringify(stop).includes('sensitive native diagnostic'));
      assert.equal(tries,1);
      const retry=await tool(client,'computer_session_stop',{});
      assert.equal(retry.structuredContent.error.code,'E_COMPUTER_SHUTDOWN_UNVERIFIED');
    });
    assert.throws(()=>ingress.admit({signal:new AbortController().signal,execute:async()=>({status:'applied'}),close(){}}),
      /E_COMPUTER_SHUTDOWN_UNVERIFIED/);
  }finally{await ingress?.close().catch(()=>{});await server.close()}
});

test('loss of ordinary upstream revokes native lease and prevents reuse',async()=>{
  const server=upstream([definition('tunnel_probe')],()=>assert.fail('unexpected legacy dispatch'));
  const [a,b]=InMemoryTransport.createLinkedPair();
  let ingress;
  let revoked=0;
  try{
    await server.connect(a);
    ingress=await createProtectedMainIngress(b,new AbortController().signal);
    ingress.admit({signal:new AbortController().signal,execute:async()=>({status:'denied'}),close(){revoked++}});
    await server.close();
    await ingress.closed;
    assert.equal(revoked,1);
    assert.throws(()=>ingress.createServer(),/E_MAIN_INGRESS_CLOSED/);
  }finally{await ingress?.close();await server.close()}
});


test('issued ordinary transport consumes preconnected streams and closes on peer loss',async()=>{
  const {PassThrough}=await import('node:stream');
  const {createIssuedLegacyMcpTransport}=await import('../dist/security/issued-legacy-mcp-transport.js');
  const a=new PassThrough(),b=new PassThrough();
  const server=upstream([definition('tunnel_probe')],()=>{});
  const peer=createIssuedLegacyMcpTransport(b,a);
  const ingressTransport=createIssuedLegacyMcpTransport(a,b);
  let ingress;
  try{
    await server.connect(peer);
    ingress=await createProtectedMainIngress(ingressTransport,new AbortController().signal);
    await withClient(ingress.createServer,async client=>{
      assert.equal((await tool(client,'tunnel_probe',{})).content[0].text,'ordinary');
    });
    await peer.close();
    await ingress.closed;
    assert.equal(a.destroyed,true);
    assert.equal(b.destroyed,true);
    assert.throws(()=>ingress.createServer(),/E_MAIN_INGRESS_CLOSED/);
  }finally{await ingress?.close();await peer.close();await ingressTransport.close()}
});

test('issued ordinary transport refuses malformed frames without retry',async()=>{
  const {PassThrough}=await import('node:stream');
  const {createIssuedLegacyMcpTransport}=await import('../dist/security/issued-legacy-mcp-transport.js');
  const incoming=new PassThrough(),outgoing=new PassThrough();
  const transport=createIssuedLegacyMcpTransport(incoming,outgoing);
  let errors=0,closes=0,messages=0;
  const closed=new Promise(resolve=>{transport.onclose=()=>{closes++;resolve()}});
  transport.onerror=()=>{errors++};
  transport.onmessage=()=>{messages++};
  await transport.start();
  incoming.write(Buffer.from('not json\n'));
  await closed;
  assert.equal(errors,1);
  assert.equal(messages,0);
  assert.equal(closes,1);
  assert.equal(incoming.destroyed,true);
  assert.equal(outgoing.destroyed,true);
  await assert.rejects(transport.start());
  await assert.rejects(transport.send({jsonrpc:'2.0',method:'ping',id:1}));
  await transport.close();
  assert.equal(closes,1);
});
