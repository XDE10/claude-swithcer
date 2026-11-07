import asyncio,os,sys,time,unittest
from contextlib import suppress
sys.path.insert(0,os.path.abspath(os.path.join(os.path.dirname(__file__),'..','app')))
from gate import Gate
from policy import Settings

BASE=dict(proxy_port=7890,controller_port=9090,gateway_port=17891,approved_ip='8.8.8.8',approved_node='safe_node',controller_secret='secret',claude_exe='',kiro_exe='')

async def closed_or_reset(reader,seconds):
    try:return await asyncio.wait_for(reader.read(),seconds)
    except (ConnectionResetError,ConnectionAbortedError,BrokenPipeError):return b''

class GateIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hits=[]
        async def upstream(reader,writer):
            try:
                data=await reader.readuntil(b'\r\n\r\n')
                self.hits.append(data)
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n');await writer.drain()
                while True:
                    block=await reader.read(8192)
                    if not block:break
                    writer.write(block);await writer.drain()
            except (OSError,asyncio.IncompleteReadError):pass
            finally:
                writer.close();await writer.wait_closed()
        self.remote=await asyncio.start_server(upstream,'127.0.0.1',0)
        port=self.remote.sockets[0].getsockname()[1]
        d=dict(BASE,proxy_port=port)
        self.gate=Gate(Settings(**d))
        self.gate.controller_at=self.gate.egress_at=time.monotonic()
        self.front=await asyncio.start_server(self.gate.serve_client,'127.0.0.1',0)
        self.port=self.front.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.gate.invalidate('test_end')
        self.front.close();self.remote.close()
        await self.front.wait_closed();await self.remote.wait_closed()
        await asyncio.sleep(.01)

    async def test_connect_forward_exact_and_echo(self):
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        w.write(b'CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n')
        await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),2),b'HTTP/1.1 200 Connection Established\r\n\r\n')
        w.write(b'TLS_SIMULATED_BYTES');await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readexactly(19),2),b'TLS_SIMULATED_BYTES')
        self.assertEqual(len(self.hits),1)
        self.assertTrue(self.hits[0].startswith(b'CONNECT example.test:443'))
        w.close()
        with suppress(ConnectionResetError,ConnectionAbortedError,BrokenPipeError):await w.wait_closed()

    async def test_bad_request_never_reaches_upstream(self):
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        w.write(b'BREACH example.test:443 HTTP/1.1\r\n\r\n');await w.drain()
        self.assertEqual(await closed_or_reset(r,2),b'')
        self.assertEqual(self.hits,[])
        w.close()
        with suppress(ConnectionResetError,ConnectionAbortedError,BrokenPipeError):await w.wait_closed()

    async def test_expired_lease_denies_new_connections(self):
        self.gate.controller_at=time.monotonic()-8
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        w.write(b'CONNECT example.test:443 HTTP/1.1\r\n\r\n');await w.drain()
        self.assertEqual(await closed_or_reset(r,2),b'')
        self.assertEqual(self.hits,[])
        w.close()
        with suppress(ConnectionResetError,ConnectionAbortedError,BrokenPipeError):await w.wait_closed()

    async def test_invalidate_terminates_existing_tunnel(self):
        r,w=await asyncio.open_connection('127.0.0.1',self.port)
        w.write(b'CONNECT example.test:443 HTTP/1.1\r\n\r\n');await w.drain()
        await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),2)
        self.gate.invalidate('policy changed')
        self.assertFalse(self.gate.safe())
        self.assertEqual(await closed_or_reset(r,2),b'')
        w.close()
        with suppress(ConnectionResetError,ConnectionAbortedError,BrokenPipeError):await w.wait_closed()

    async def test_transient_failure_closes_tunnel_and_recovers(self):
        attempts = 0

        def check(_settings):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise TimeoutError()

        reader, writer = await asyncio.open_connection('127.0.0.1', self.port)
        writer.write(b'CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n')
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 2)
        task = asyncio.create_task(self.gate.monitor('egress', check, .01, 2))
        try:
            self.assertEqual(await closed_or_reset(reader, 2), b'')
            self.assertTrue(self.gate.running)
            self.assertFalse(self.gate.safe())
            async def wait_for_recovery():
                while not self.gate.safe():
                    await asyncio.sleep(.01)
            await asyncio.wait_for(wait_for_recovery(), 3)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    async def test_1000_repeated_denials(self):
        self.gate.invalidate('controller_invalid')
        async def denied(_):
            r,w=await asyncio.open_connection('127.0.0.1',self.port)
            w.write(b'CONNECT example.test:443 HTTP/1.1\r\n\r\n');await w.drain()
            self.assertEqual(await closed_or_reset(r,3),b'')
            w.close()
            with suppress(ConnectionResetError,ConnectionAbortedError,BrokenPipeError):await w.wait_closed()
        for i in range(0,1000,40):
            await asyncio.gather(*(denied(j) for j in range(i,i+40)))
        self.assertEqual(self.hits,[])

if __name__=='__main__':unittest.main()
