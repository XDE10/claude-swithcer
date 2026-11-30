import asyncio
from contextlib import suppress
from pathlib import Path
import sys

address = sys.argv[1]
report_path = Path(sys.argv[2])
approved_hosts = {"api.ipify.org", "ipinfo.io"}

async def relay(source, sink):
    while data := await source.read(65536):
        sink.write(data)
        await sink.drain()

async def socks(reader, writer):
    upstream = None
    try:
        assert await reader.readexactly(1) == b"\x05"
        methods = await reader.readexactly((await reader.readexactly(1))[0])
        assert 0 in methods
        writer.write(b"\x05\x00")
        await writer.drain()
        assert await reader.readexactly(4) == b"\x05\x01\x00\x03"
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode("ascii")
        port = int.from_bytes(await reader.readexactly(2), "big")
        assert host in approved_hosts and port == 443
        peer, upstream = await asyncio.wait_for(asyncio.open_connection(host, port, family=2), 8)
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        tasks = [asyncio.create_task(relay(reader, upstream)), asyncio.create_task(relay(peer, writer))]
        _, pending = await asyncio.wait(tasks, timeout=60, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    except (AssertionError, ConnectionError, asyncio.IncompleteReadError, TimeoutError, UnicodeError):
        pass
    finally:
        if upstream is not None:
            upstream.close()
        writer.close()

async def report(reader, writer):
    try:
        headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        length = 0
        for line in headers.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        assert headers.startswith(b"POST /result ") and 0 < length <= 8192
        body = (await asyncio.wait_for(reader.readexactly(length), 8)).decode("utf-8", "replace")
        with report_path.open("a", encoding="utf-8") as result:
            result.write(body.replace("\r", "").replace("\n", " ") + "\n")
        print(body, flush=True)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
    except (AssertionError, ValueError, ConnectionError, asyncio.IncompleteReadError, TimeoutError):
        pass
    finally:
        writer.close()

async def main():
    socks_server = await asyncio.start_server(socks, address, 31080)
    report_server = await asyncio.start_server(report, address, 31081)
    async with socks_server, report_server:
        await asyncio.gather(socks_server.serve_forever(), report_server.serve_forever())

asyncio.run(main())
