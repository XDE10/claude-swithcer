"""Exercise the separate watchdog without touching production WFP or clients."""

import ctypes
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from ctypes import wintypes


class WatchScope(ctypes.Structure):
    _fields_ = [('helper', ctypes.c_wchar * 2048), ('command', ctypes.c_wchar * 4096)]


class WatchState(ctypes.Structure):
    _fields_ = [
        ('progress', ctypes.c_longlong), ('phase', wintypes.LONG),
        ('log', ctypes.c_wchar * 2048), ('scope', WatchScope * 2),
    ]


@unittest.skipUnless(os.name == 'nt', 'Windows watchdog integration')
class NativeWatchdogTest(unittest.TestCase):
    def test_stale_parent_is_killed_after_two_recovery_actions(self):
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateFileMappingW.argtypes = (
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, wintypes.LPCWSTR,
        )
        kernel.CreateFileMappingW.restype = wintypes.HANDLE
        kernel.MapViewOfFile.argtypes = (
            wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_size_t,
        )
        kernel.MapViewOfFile.restype = ctypes.c_void_p
        kernel.UnmapViewOfFile.argtypes = (ctypes.c_void_p,)
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel.GetTickCount64.restype = ctypes.c_ulonglong
        bin_dir = Path(__file__).resolve().parents[1] / 'bin'
        staged = bin_dir / 'AISLiteWatchdog.next.exe'
        installed = bin_dir / 'AISLiteWatchdog.exe'
        executable = staged if staged.is_file() else installed
        self.assertTrue(executable.is_file())
        with tempfile.TemporaryDirectory() as temporary, subprocess.Popen(
            [sys.executable, '-c', 'import time; time.sleep(30)'],
            creationflags=subprocess.CREATE_NO_WINDOW,
        ) as dummy:
            mapping = kernel.CreateFileMappingW(-1, None, 4, 0, ctypes.sizeof(WatchState), None)
            parent = kernel.OpenProcess(0x100001, True, dummy.pid)
            self.assertTrue(mapping and parent)
            view = kernel.MapViewOfFile(mapping, 0xF001F, 0, 0, ctypes.sizeof(WatchState))
            self.assertTrue(view)
            try:
                os.set_handle_inheritable(mapping, True)
                state = WatchState.from_address(view)
                directory = Path(temporary)
                state.log = str(directory / 'watchdog.log')
                state.phase = 1
                state.progress = kernel.GetTickCount64() - 7900
                cmd = str(Path(os.environ['SystemRoot']) / 'System32' / 'cmd.exe')
                for i in range(2):
                    state.scope[i].helper = cmd
                    state.scope[i].command = f'"{cmd}" /d /c echo done>"{directory / str(i)}"'
                startup = subprocess.STARTUPINFO(lpAttributeList={'handle_list': [parent, mapping]})
                watcher = subprocess.Popen(f'"{executable}" {parent} {mapping}',
                    executable=str(executable), startupinfo=startup, close_fds=True)
                self.addCleanup(lambda: watcher.kill() if watcher.poll() is None else None)
                self.assertEqual(watcher.wait(timeout=10), 0)
                self.assertEqual(dummy.wait(timeout=3), 3)
                for i in range(2):
                    self.assertEqual((directory / str(i)).read_text().strip(), 'done')
                self.assertIn('reapplied both', (directory / 'watchdog.log').read_text())
            finally:
                kernel.UnmapViewOfFile(view)
                kernel.CloseHandle(parent)
                kernel.CloseHandle(mapping)
                if dummy.poll() is None:
                    dummy.kill()


if __name__ == '__main__':
    unittest.main()
