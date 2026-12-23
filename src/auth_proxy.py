"""Local relay that adds credentials to an upstream proxy.

Chrome has no command-line way to pass proxy credentials, and branded Chrome no longer honours
--load-extension, so an extension that answers the auth prompt is silently ignored (and the traffic
goes out directly). Instead Chrome is pointed at this relay on 127.0.0.1, which authenticates against
the real proxy. If the upstream is unreachable or rejects the login the connection is dropped, so
Chrome reports a network error; nothing ever falls back to a direct connection.
"""
import asyncio
import base64
import logging
from urllib.parse import unquote, urlsplit

HANDSHAKE_TIMEOUT = 30
MAX_HEAD = 256 * 1024


def split_credentials(proxy: dict):
    """Return (scheme, host, port, username, password); credentials may also be inside the URL."""
    url = urlsplit(proxy['url'])
    username = proxy.get('username') or (unquote(url.username) if url.username else None)
    password = proxy.get('password') or (unquote(url.password) if url.password else None)
    default_port = {'https': 443, 'http': 80}.get(url.scheme, 1080)
    return url.scheme.lower(), url.hostname, url.port or default_port, username, password


class AuthProxyRelay:
    def __init__(self, proxy: dict):
        self.scheme, self.host, self.port, username, password = split_credentials(proxy)
        if self.scheme not in ('http', 'https', 'socks5', 'socks5h'):
            raise ValueError(f"Proxy scheme '{self.scheme}' does not support username/password.")
        self.username = (username or '').encode()
        self.password = (password or '').encode()
        self._socks = self.scheme.startswith('socks5')
        if self._socks and (len(self.username) > 255 or len(self.password) > 255):
            raise ValueError('SOCKS5 proxy username/password is too long.')
        self._server = None
        self._tasks = set()

    @property
    def url(self) -> str:
        port = self._server.sockets[0].getsockname()[1]
        return f"{'socks5' if self._socks else 'http'}://127.0.0.1:{port}"

    async def start(self):
        self._server = await asyncio.start_server(self._client, '127.0.0.1', 0, limit=MAX_HEAD)
        return self

    async def stop(self):
        if self._server is not None:
            self._server.close()
        for task in list(self._tasks):
            task.cancel()

    async def _client(self, reader, writer):
        task = asyncio.current_task()
        self._tasks.add(task)
        up_writer = None
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port, limit=MAX_HEAD,
                                        ssl=True if self.scheme == 'https' else None),
                HANDSHAKE_TIMEOUT)
            handshake = self._socks_handshake if self._socks else self._http_handshake
            await handshake(reader, writer, up_reader, up_writer)
            await self._relay(reader, writer, up_reader, up_writer)
        except asyncio.CancelledError:
            pass  # relay is shutting down
        except Exception as e:
            logging.warning('Proxy %s:%s connection failed: %s', self.host, self.port, e or type(e).__name__)
        finally:
            self._tasks.discard(task)
            for w in (writer, up_writer):
                if w is not None:
                    w.close()

    async def _http_handshake(self, reader, writer, up_reader, up_writer):
        head = await reader.readuntil(b'\r\n\r\n')
        lines = head[:-4].split(b'\r\n')
        is_connect = lines[0].upper().startswith(b'CONNECT ')
        drop = {b'proxy-authorization', b'proxy-connection'}
        if not is_connect:
            drop.add(b'connection')
        lines = [lines[0]] + [h for h in lines[1:] if h.split(b':', 1)[0].strip().lower() not in drop]
        lines.append(b'Proxy-Authorization: Basic ' + base64.b64encode(self.username + b':' + self.password))
        if not is_connect:
            # One request per connection: only the first head on a connection gets credentials.
            lines.append(b'Connection: close')
        up_writer.write(b'\r\n'.join(lines) + b'\r\n\r\n')
        await up_writer.drain()

        if is_connect:
            reply = await asyncio.wait_for(up_reader.readuntil(b'\r\n\r\n'), HANDSHAKE_TIMEOUT)
            self._check_http_status(reply)
            writer.write(reply)
        else:
            # The request body may have to be sent before the proxy answers.
            body = asyncio.ensure_future(self._pipe(reader, up_writer))
            try:
                status = await up_reader.readuntil(b'\r\n')
                self._check_http_status(status)
                writer.write(status)
                await self._pipe(up_reader, writer)
            finally:
                body.cancel()

    @staticmethod
    def _check_http_status(reply: bytes):
        parts = reply.split(None, 2)
        if len(parts) > 1 and parts[1] == b'407':
            raise ConnectionError('proxy rejected the username/password')

    async def _socks_handshake(self, reader, writer, up_reader, up_writer):
        # Chrome side: no authentication
        _, count = await reader.readexactly(2)
        await reader.readexactly(count)
        # Upstream side: username/password (RFC 1929)
        up_writer.write(b'\x05\x01\x02')
        if await asyncio.wait_for(up_reader.readexactly(2), HANDSHAKE_TIMEOUT) != b'\x05\x02':
            raise ConnectionError('SOCKS5 proxy does not accept username/password')
        up_writer.write(b'\x01' + bytes([len(self.username)]) + self.username
                        + bytes([len(self.password)]) + self.password)
        reply = await asyncio.wait_for(up_reader.readexactly(2), HANDSHAKE_TIMEOUT)
        if reply[1] != 0:
            raise ConnectionError('proxy rejected the username/password')
        writer.write(b'\x05\x00')

    async def _relay(self, reader, writer, up_reader, up_writer):
        pipes = [asyncio.ensure_future(self._pipe(reader, up_writer)),
                 asyncio.ensure_future(self._pipe(up_reader, writer))]
        try:
            await asyncio.gather(*pipes)
        finally:
            for p in pipes:
                p.cancel()

    @staticmethod
    async def _pipe(reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
        except (ConnectionError, OSError):
            writer.close()
