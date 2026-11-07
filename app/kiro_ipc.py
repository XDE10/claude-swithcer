"""Keep Windows asyncio wakeups inside Kiro's WFP loopback port range."""

import errno
import socket


_original_socketpair = socket.socketpair


def _socketpair(family=None, type=socket.SOCK_STREAM, proto=0):
    if family not in (None, socket.AF_INET):
        return _original_socketpair(family, type, proto)

    with socket.socket(socket.AF_INET, type, proto) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        for port in range(65472, 65536):
            try:
                listener.bind(('127.0.0.1', port))
                break
            except OSError as exc:
                if exc.errno not in (errno.EADDRINUSE, errno.EACCES, 10048, 10013):
                    raise
        else:
            raise OSError(errno.EADDRINUSE, 'Kiro loopback IPC ports are busy')
        listener.listen(1)
        listener.settimeout(1)
        client = socket.socket(socket.AF_INET, type, proto)
        try:
            client.settimeout(1)
            client.connect(listener.getsockname())
            peer, address = listener.accept()
            if address != client.getsockname():
                peer.close()
                raise ConnectionError('Unexpected Kiro loopback IPC peer')
            client.settimeout(None)
            return client, peer
        except BaseException:
            client.close()
            raise


if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
    socket.socketpair = _socketpair
