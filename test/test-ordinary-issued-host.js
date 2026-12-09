import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { createIssuedLegacyMcpTransport } from '../dist/security/issued-legacy-mcp-transport.js';

const source = resolve(import.meta.dirname, '..');
const controlName = id => '\\\\.\\pipe\\RDesktopCommander.OrdinaryMcp.v1.' + id;


async function readIssuedHello(socket) {
    const deadline = AbortSignal.timeout(5000);
    while (socket.readableLength < 20) {
        await once(socket, 'readable', { signal: deadline });
    }
    const hello = socket.read(20);
    assert.equal(hello.subarray(0, 4).toString('ascii'), 'RDO1',
        'ordinary host must attest to the native owner before any SDK RPC');
    assert.equal(hello.length, 20);
    assert.equal(socket.readableLength, 0,
        'SDK bytes must not precede native owner acknowledgement');
    return hello.subarray(4).toString('hex');
}

async function runFixture(command, exercise) {
    const id = randomBytes(16).toString('hex');
    const directory = await mkdtemp(join(tmpdir(), 'rdc-ordinary-issued-'));
    const listener = createServer();
    const endpoint = controlName(id);
    const connected = once(listener, 'connection');
    listener.listen(endpoint);
    await once(listener, 'listening');
    const child = spawn(process.execPath, ['dist/ordinary-host.js', ...(command ?? [id])], {
        cwd: source, stdio: ['ignore','pipe','pipe'],
        env: { ...process.env,
            HOME: directory, USERPROFILE: directory, APPDATA: join(directory, 'appdata'),
            LOCALAPPDATA: join(directory, 'localappdata'),
            DESKTOP_COMMANDER_CONFIG_DIR: join(directory, 'config'),
            DESKTOP_COMMANDER_DISABLE_TELEMETRY: '1',
            PUPPETEER_SKIP_DOWNLOAD: '1', NODE_OPTIONS: '',
            DC_FLAG_URL: 'http://127.0.0.1:9/',
        },
    });
    let socket;
    try {
        await exercise({child, connected, id, endpoint, getSocket: () => socket,
            adoptSocket: s => {socket=s; return s;}});
    } finally {
        socket?.destroy();
        if (child.exitCode === null && child.signalCode === null) {
            const exit = once(child, 'exit').catch(() => {});
            child.kill();
            await Promise.race([exit, new Promise(resolve => setTimeout(resolve, 4000))]);
            if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
        }
        await new Promise(resolve=>listener.close(resolve));
        await rm(directory,{recursive:true,force:true});
    }
}

test('ordinary user runtime attaches only to one issuer-created local endpoint and provides real MCP tools',
    {timeout:45000,skip:process.platform!=='win32'}, async()=>{
    assert.ok(existsSync(resolve(source,'dist/ordinary-host.js')),'must ship an ordinary host entrypoint');
    await runFixture(null, async({child,connected,adoptSocket,id})=>{
        const [socket]=await Promise.race([
            connected,
            once(child,'exit').then(([code])=>{throw Error('E_ORDINARY_HOST_STARTUP_'+code);}),
        ]);
        adoptSocket(socket);
        const sent = await readIssuedHello(socket);
        assert.equal(sent, id, 'only the issued process may claim the owner channel');
        socket.write(Buffer.from('RDOA','ascii'));
        const client=new Client({name:'rdc-ordinary-host-proof',version:'1'});
        try{
            await client.connect(createIssuedLegacyMcpTransport(socket,socket));
            const {tools}=await client.listTools();
            const names=tools.map(t=>t.name);
            assert.ok(names.includes('tunnel_probe'));
            assert.ok(names.includes('start_process'));
            assert.ok(names.includes('read_file'));
            assert.ok(!names.includes('computer_interact'));
            assert.ok(!names.includes('computer_inspect_scoped'));
            const value='d'.repeat(32);
            const reply=await client.callTool({name:'tunnel_probe',arguments:{challenge:value}});
            assert.equal(reply.structuredContent.challenge,value);
            const denied=await client.callTool({name:'computer_interact',arguments:{
                snapshotId:'a'.repeat(32),elementId:'e1',kind:'invoke'}});
            assert.equal(denied.isError,true);
            assert.equal(child.exitCode,null,'ordinary process must remain owned while MCP is active');
        }finally{
            await client.close();
        }
    });
});

test('ordinary runtime never accepts noncanonical or extra launch selectors',
    {timeout:15000,skip:process.platform!=='win32'}, async()=>{
    assert.ok(existsSync(resolve(source,'dist/ordinary-host.js')),'must ship an ordinary host entrypoint');
    for(const args of [['0'.repeat(32)],['../untrusted'],['a'.repeat(31)],['a'.repeat(32),'extra']]){
        await runFixture(args,async({child})=>{
            const code = child.exitCode !== null ? child.exitCode : (await once(child,'exit'))[0];
            assert.equal(code,1);
        });
    }
});

test('ordinary host cannot start MCP without the exact native owner acknowledgement',
    {timeout:12000,skip:process.platform!=='win32'},async()=>{
    for(const reply of ['NOPE','RDOX']) {
        await runFixture(null,async({child,connected,adoptSocket,id})=>{
            const [socket]=await Promise.race([
                connected,
                once(child,'exit').then(([code])=>{throw Error('E_ORDINARY_HOST_STARTUP_'+code);}),
            ]);
            adoptSocket(socket);
            assert.equal(await readIssuedHello(socket),id);
            socket.write(Buffer.from(reply,'ascii'));
            const exit = child.exitCode !== null ? child.exitCode : (await once(child,'exit'))[0];
            assert.equal(exit,1,'forged owner ACK must refuse MCP startup');
        });
    }
});
