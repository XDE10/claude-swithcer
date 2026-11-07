"""On-demand HTTP proxy gate. It NEVER resolves or connects to an internet host.

Only calls to a *numeric IPv4 loopback* FlClash proxy are allowed. All active
connections are invalidated if controller or egress verification fails. Windows
WFP rules must independently prevent protected clients from going anywhere else.
"""
import argparse
import ctypes
import asyncio
import json
import os
import pathlib
import signal
import socket
import sys
import time
import urllib.error
from contextlib import suppress

from policy import Settings, validate_controller, verify_egress, is_lease_fresh

class Gate:
    def __init__(self, settings, ready_path=None, parent_pid=None):
        self.settings=settings
        self.ready_path=pathlib.Path(ready_path) if ready_path else None
        self.controller_at=None
        self.egress_at=None
        self.running=True
        self.paused=set()
        self.connections=set()
        self.server=None
        self.failed=None
        self.started_at=time.time()
        self.parent_handle=None
        if parent_pid and os.name=='nt':
            kernel=ctypes.WinDLL('kernel32',use_last_error=True)
            kernel.OpenProcess.argtypes=(ctypes.c_uint32,ctypes.c_int,ctypes.c_uint32)
            kernel.OpenProcess.restype=ctypes.c_void_p
            handle=kernel.OpenProcess(0x00100000,False,parent_pid) # SYNCHRONIZE, pinned HANDLE
            if not handle:raise RuntimeError('parent process cannot be watched')
            self.parent_handle=handle

    def safe(self):
        return self.running and not self.paused and is_lease_fresh(self.controller_at,self.egress_at)

    def invalidate(self, reason, phase='session'):
        self.failed=type(reason).__name__ if isinstance(reason,Exception) else str(reason)
        self.report('stopped', phase, self.failed)
        self.running=False
        if self.ready_path:
            with suppress(OSError):self.ready_path.unlink()
        self.close_tunnels()
        if self.server:self.server.close()

    def report(self, event, phase, reason):
        print(f'{time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())} {event} {phase} {reason}',
              file=sys.stderr, flush=True)

    def close_tunnels(self):
        for w in tuple(self.connections):
            w.close()

    async def verify(self, phase, check, timeout):
        await asyncio.wait_for(asyncio.to_thread(check,self.settings),timeout=timeout)
        setattr(self, phase+'_at', time.monotonic())

    @staticmethod
    def transient(exc):
        if isinstance(exc, urllib.error.HTTPError):
            return exc.code == 429 or 500 <= exc.code < 600
        if isinstance(exc, urllib.error.URLError):
            exc=exc.reason
        return isinstance(exc, (TimeoutError, ConnectionError))

    async def monitor(self, phase, check, interval, timeout):
        try:
            while self.running:
                await asyncio.sleep(1 if phase in self.paused else interval)
                if phase == 'controller' and self.parent_handle:
                    k=ctypes.WinDLL('kernel32')
                    k.WaitForSingleObject.argtypes=(ctypes.c_void_p,ctypes.c_uint32)
                    if k.WaitForSingleObject(self.parent_handle,0)!=0x102: # WAIT_TIMEOUT
                        raise RuntimeError('launcher no longer active')
                try:
                    await self.verify(phase, check, timeout)
                except Exception as exc:
                    if not self.transient(exc):
                        raise
                    self.paused.add(phase)
                    self.close_tunnels()
                    self.report('paused', phase, type(exc).__name__)
                else:
                    if phase in self.paused:
                        self.paused.remove(phase)
                        self.report('recovered', phase, 'verification passed')
        except asyncio.CancelledError:
            raise
        except BaseException as exc:
            self.invalidate(exc, phase)

    async def pump(self,reader,writer):
        while self.running:
            data=await reader.read(65536)
            if not data:break
            writer.write(data)
            await writer.drain()

    async def serve_client(self,cr,cw):
        self.connections.add(cw)
        upw=None
        try:
            if not self.safe(): return
            # Proxy request line + headers bounded. No DNS, redirect, or user URL resolution.
            first=await asyncio.wait_for(cr.readuntil(b'\r\n\r\n'),timeout=6)
            if len(first)>16384: return
            line=first.split(b'\r\n',1)[0]
            parts=line.split(b' ')
            if len(parts)!=3 or parts[2] not in (b'HTTP/1.0',b'HTTP/1.1'):
                return
            if parts[0] not in (b'CONNECT',b'GET',b'POST',b'HEAD',b'PUT',b'DELETE',b'OPTIONS',b'PATCH'):
                return
            if b'\x00' in first or b'\n\n' in first or b'\r\r' in first:
                return
            if not self.safe():return
            upr,upw=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',self.settings.proxy_port),timeout=3)
            self.connections.add(upw)
            if not self.safe():return
            upw.write(first);await upw.drain()
            tasks=[asyncio.create_task(self.pump(cr,upw)),asyncio.create_task(self.pump(upr,cw))]
            done,pending=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            for t in pending:t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
        except (asyncio.IncompleteReadError,asyncio.LimitOverrunError,asyncio.TimeoutError,ConnectionError,OSError):
            pass
        finally:
            if upw:
                self.connections.discard(upw)
                upw.close()
                with suppress(Exception):await asyncio.wait_for(upw.wait_closed(),timeout=.4)
            self.connections.discard(cw)
            cw.close()
            with suppress(Exception):await asyncio.wait_for(cw.wait_closed(),timeout=.4)

    async def run(self):
        checks = (
            ('controller', validate_controller, 3, 5),
            ('egress', verify_egress, 15, 12),
        )
        for phase, check, _, timeout in checks:
            try:
                await self.verify(phase, check, timeout)
            except Exception as exc:
                self.invalidate(exc, phase)
                raise
        # Startup egress may take longer than the controller freshness window.
        if time.monotonic()-self.controller_at>=3:
            try:
                await self.verify('controller', validate_controller, 5)
            except Exception as exc:
                self.invalidate(exc, 'controller')
                raise
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,0)
        if os.name=='nt' and hasattr(socket,'SO_EXCLUSIVEADDRUSE'):
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        try:
            sock.bind(('127.0.0.1',self.settings.gateway_port))
            sock.listen(32);sock.setblocking(False)
            self.server=await asyncio.start_server(self.serve_client,sock=sock,limit=16384)
            if self.ready_path:
                self.ready_path.parent.mkdir(parents=True,exist_ok=True)
                temp=self.ready_path.with_name(self.ready_path.name+'.tmp')
                temp.write_text(json.dumps({'pid':os.getpid(),'port':self.settings.gateway_port,'time':time.time(),'startedAt':self.started_at,'executable':sys.executable}),encoding='utf-8')
                os.replace(temp,self.ready_path)
            tasks=[asyncio.create_task(self.monitor(*check)) for check in checks]
            try:
                while self.running:
                    await asyncio.sleep(.25)
                    if self.running and not is_lease_fresh(self.controller_at,self.egress_at):
                        phase = 'controller' if time.monotonic()-self.controller_at>=7 else 'egress'
                        self.invalidate('verification lease expired', phase)
            finally:
                self.running=False
                for task in tasks:task.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
                self.server.close();await self.server.wait_closed()
        finally:
            sock.close()
            if self.parent_handle and os.name=='nt':ctypes.WinDLL('kernel32').CloseHandle(ctypes.c_void_p(self.parent_handle))
            if self.ready_path:
                with suppress(OSError):self.ready_path.unlink()
        return 3 if self.failed else 0

async def _main():
    p=argparse.ArgumentParser()
    p.add_argument('command',choices=('check','run'))
    p.add_argument('--config',required=True)
    p.add_argument('--ready-file')
    p.add_argument('--parent-pid',type=int)
    args=p.parse_args()
    settings=Settings.read(args.config)
    if args.command=='check':
        await asyncio.to_thread(validate_controller,settings)
        await asyncio.to_thread(verify_egress,settings)
        print('FLCLASH_ONLY_PREFLIGHT_OK')
        return 0
    g=Gate(settings,args.ready_file,args.parent_pid)
    return await g.run()

if __name__=='__main__':
    try:sys.exit(asyncio.run(_main()))
    except (OSError,ValueError,RuntimeError,TimeoutError) as exc:
        # Never expose URL, controller secret, or actual proxy credentials.
        print('LITE_GATE_FAIL:'+type(exc).__name__,file=sys.stderr)
        sys.exit(3)
