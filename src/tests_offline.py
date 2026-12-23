"""Regression tests that need Chrome but no internet: every page and proxy is served locally.

    python -m unittest -v tests_offline
"""
import asyncio
import base64
import glob
import http.server
import logging
import os
import socketserver
import tempfile
import threading
import time
import unittest
from unittest import mock

import flaresolverr_service as service
import page
import utils
from dtos import (STATUS_ERROR, STATUS_OK, ChallengeResolutionResultT, ChallengeResolutionT,
                  V1RequestBase)

USER, PASSWORD = 'test_user', 'p@ss:w%rd'


class QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # the browser dropping a connection is expected here


class Site(http.server.BaseHTTPRequestHandler):
    posts = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.posts.append(self.rfile.read(int(self.headers['Content-Length'])).decode())
        self.do_GET()

    def do_GET(self):
        self.send_response(404 if self.path == '/empty404' else 200)
        self.send_header('Content-Type', 'text/html')
        if self.path == '/set-cookie':
            self.send_header('Set-Cookie', 'srv=1')
        self.end_headers()
        if self.path in ('/empty404', '/favicon.ico'):
            return
        title = 'Just a moment...' if self.path.startswith('/challenge') else 'Local'
        self.wfile.write(f'<!DOCTYPE html><html><title>{title}</title><body>START '
                         f'path={self.path} cookie=[{self.headers.get("Cookie")}]'.encode())
        if self.path == '/trickle':
            self.wfile.flush()
            time.sleep(1)
        if self.path == '/challenge-check':
            self.wfile.write(b'<input type="hidden" name="cf-turnstile-response">')
        if self.path == '/big':
            self.wfile.write(b'<p>row of text</p>' * 60000)
        self.wfile.write(b'THE-END</body></html>')


class HttpProxy(http.server.BaseHTTPRequestHandler):
    """Answers every plain HTTP request itself, so only proxied traffic can see its page."""
    seen = []

    def log_message(self, *args):
        pass

    def authorized(self):
        expected = 'Basic ' + base64.b64encode(f'{USER}:{PASSWORD}'.encode()).decode()
        ok = self.headers.get('Proxy-Authorization') == expected
        self.seen.append((self.command, self.path, ok))
        if not ok:
            self.send_response(407)
            self.send_header('Proxy-Authenticate', 'Basic realm="test"')
            self.end_headers()
        return ok

    def do_GET(self):
        if self.authorized():
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b'<html><title>P</title><body>VIA PROXY</body></html>')

    def do_CONNECT(self):
        if self.authorized():
            self.send_error(502)


class SocksProxy(socketserver.StreamRequestHandler):
    seen = []

    def handle(self):
        methods = self.rfile.read(self.rfile.read(2)[1])
        if 2 not in methods:
            self.wfile.write(b'\x05\xff')
            return
        self.wfile.write(b'\x05\x02')
        self.rfile.read(1)
        user = self.rfile.read(self.rfile.read(1)[0]).decode()
        password = self.rfile.read(self.rfile.read(1)[0]).decode()
        ok = (user, password) == (USER, PASSWORD)
        self.wfile.write(b'\x01' + (b'\x00' if ok else b'\x01'))
        if not ok:
            return
        head = self.rfile.read(4)
        if len(head) < 4:
            return  # spare connection the browser never used
        kind = head[3]
        host = self.rfile.read(self.rfile.read(1)[0]).decode() if kind == 3 else str(self.rfile.read(4))
        self.rfile.read(2)
        self.seen.append(host)
        self.wfile.write(b'\x05\x00\x00\x01' + bytes(6))
        while self.rfile.readline().strip():
            pass
        self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n'
                         b'<html><title>P</title><body>VIA SOCKS</body></html>')


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def profiles():
    return set(glob.glob(os.path.join(tempfile.gettempdir(), 'uc_*')))


class Base(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        service.cookie_cache.clear()

    def request(self, cmd='request.get', **params):
        params.setdefault('maxTimeout', 30000)
        return service.controller_v1_endpoint(V1RequestBase(dict(cmd=cmd, **params)))

    def ok(self, **params):
        res = self.request(**params)
        self.assertEqual(STATUS_OK, res.status, res.message)
        return res.solution


class BrowserTests(Base):
    @classmethod
    def setUpClass(cls):
        cls.site = QuietServer(('127.0.0.1', 0), Site)
        cls.url = f'http://127.0.0.1:{serve(cls.site)}'
        cls.http_proxy = f'http://127.0.0.1:{serve(QuietServer(("127.0.0.1", 0), HttpProxy))}'
        socks = socketserver.ThreadingTCPServer(('127.0.0.1', 0), SocksProxy)
        socks.daemon_threads = True
        cls.socks_proxy = f'socks5://127.0.0.1:{serve(socks)}'
        utils.get_user_agent()

    def setUp(self):
        super().setUp()
        Site.posts.clear()
        HttpProxy.seen.clear()
        SocksProxy.seen.clear()

    def test_page_and_server_cookie(self):
        solution = self.ok(url=self.url + '/set-cookie')
        self.assertTrue(solution.response.startswith('<!DOCTYPE html>'))
        self.assertIn('THE-END', solution.response)
        self.assertEqual(self.url + '/set-cookie', solution.url)
        self.assertEqual([('srv', '1')], [(c['name'], c['value']) for c in solution.cookies])

    def test_client_cookies_with_and_without_domain(self):
        solution = self.ok(url=self.url + '/x', cookies=[
            {'name': 'a', 'value': '1'}, {'name': 'b', 'value': '2', 'domain': '127.0.0.1'}])
        self.assertIn('a=1', solution.response)
        self.assertIn('b=2', solution.response)

    def test_slow_page_is_complete(self):
        self.assertIn('THE-END', self.ok(url=self.url + '/trickle').response)

    def test_large_page(self):
        self.assertIn('THE-END', self.ok(url=self.url + '/big').response)

    def test_empty_error_page_is_not_a_network_error(self):
        self.ok(url=self.url + '/empty404')
        self.ok(cmd='request.post', url=self.url + '/empty404', postData='a=1')

    def test_post_is_reliable_and_encoded(self):
        for i in range(8):
            solution = self.ok(cmd='request.post', url=self.url + '/form?q=a%26b&n=1#top',
                               postData=f'i={i}&t=a%26b%20%22c%22%3C&u=%C3%A9')
            self.assertIn('THE-END', solution.response)
            self.assertIn('path=/form?q=a%26b&amp;n=1', solution.response)
        self.assertEqual([f'i={i}&t=a%26b+%22c%22%3C&u=%C3%A9' for i in range(8)], Site.posts)

    def test_slow_post_is_complete(self):
        self.assertIn('THE-END', self.ok(cmd='request.post', url=self.url + '/trickle', postData='a=1').response)

    def test_unreachable_targets_fail(self):
        for cmd, extra in (('request.get', {}), ('request.post', {'postData': 'a=1'})):
            res = self.request(cmd=cmd, url='http://does-not-exist.invalid/', **extra)
            self.assertEqual(STATUS_ERROR, res.status)
            self.assertIn('net::ERR_NAME_NOT_RESOLVED', res.message)
        res = self.request(url='http://example.invalid/', proxy={'url': 'http://127.0.0.1:1'})
        self.assertIn('net::ERR_PROXY_CONNECTION_FAILED', res.message)
        self.assertEqual({}, service.cookie_cache)

    def test_unsolved_challenge_reports_reason(self):
        for path, reason in (('/challenge', 'js_timeout'), ('/challenge-check', 'human_check')):
            start = time.time()
            res = self.request(url=self.url + path, maxTimeout=10000)
            self.assertIn(f'[{reason}]', res.message)
            self.assertEqual(reason, service._extract_failure_reason(res.message))
            self.assertLess(time.time() - start, 11)

    def test_proxy_login(self):
        for proxy in ({'url': self.http_proxy, 'username': USER, 'password': PASSWORD},
                      {'url': self.http_proxy.replace('//', f'//{USER}:p%40ss%3Aw%25rd@')}):
            HttpProxy.seen.clear()
            self.assertIn('VIA PROXY', self.ok(url='http://site.invalid/', proxy=proxy).response)
            self.assertIn(('GET', 'http://site.invalid/', True), HttpProxy.seen)

    def test_proxy_login_https_goes_through_proxy(self):
        res = self.request(url='https://site.invalid/',
                           proxy={'url': self.http_proxy, 'username': USER, 'password': PASSWORD})
        self.assertIn('net::ERR_', res.message)
        self.assertIn(('CONNECT', 'site.invalid:443', True), HttpProxy.seen)

    def test_socks_proxy_login(self):
        solution = self.ok(url='http://site.invalid/',
                           proxy={'url': self.socks_proxy, 'username': USER, 'password': PASSWORD})
        self.assertIn('VIA SOCKS', solution.response)
        self.assertIn('site.invalid', SocksProxy.seen)

    def test_wrong_proxy_login_fails(self):
        for url in (self.http_proxy, self.socks_proxy):
            res = self.request(url='http://site.invalid/',
                               proxy={'url': url, 'username': USER, 'password': 'wrong'})
            self.assertEqual(STATUS_ERROR, res.status, url)
            self.assertIn('net::ERR_', res.message)

    def test_session_with_proxy_login(self):
        self.assertEqual(STATUS_OK, self.request(cmd='sessions.create', session='p', proxy={
            'url': self.http_proxy, 'username': USER, 'password': PASSWORD}).status)
        try:
            for _ in range(2):
                self.assertIn('VIA PROXY', self.ok(url='http://site.invalid/', session='p').response)
        finally:
            self.request(cmd='sessions.destroy', session='p')

    def test_profiles_are_removed(self):
        before = profiles()
        self.ok(url=self.url + '/x')
        self.request(cmd='sessions.create', session='t')
        self.assertTrue(profiles() - before)
        self.request(cmd='sessions.destroy', session='t')
        self.assertEqual(set(), profiles() - before)

    @unittest.skipIf(os.name == 'nt', 'Chrome temp files are only swept on Linux/macOS')
    def test_old_chrome_temp_files_are_swept(self):
        old, new = (tempfile.mkdtemp(prefix='com.google.Chrome.', dir=utils.TEMP_DIR) for _ in range(2))
        os.utime(old, (0, 0))
        self.ok(url=self.url + '/x')
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(new))


class LogicTests(Base):
    """No browser at all."""

    def setUp(self):
        super().setUp()
        self.calls, self.delay = [], 0

        async def browser(proxy=None):
            return mock.Mock(spec=['stop']), mock.Mock()

        async def solve(req, _browser, _tab, method, _deadline):
            self.calls.append((method, req.url))
            await asyncio.sleep(self.delay)
            return ChallengeResolutionT({'status': STATUS_OK, 'message': 'Challenge solved!', 'result': {
                'cookies': [{'name': 'c', 'value': '1'}], 'userAgent': 'UA', 'response': 'x'}})

        for patch in (mock.patch.object(utils, 'get_browser', browser),
                      mock.patch.object(utils, 'USER_AGENT', 'UA'),
                      mock.patch.object(service, '_evil_logic_async', solve),
                      mock.patch.object(service, 'MAX_CONCURRENT_SOLVES', 2),
                      mock.patch.object(service, '_solve_semaphore', threading.BoundedSemaphore(2))):
            patch.start()
            self.addCleanup(patch.stop)

    def burst(self, count, timeout):
        results = []

        def one(i):
            start = time.time()
            res = self.request(url=f'http://h{i}/', maxTimeout=timeout)
            results.append((time.time() - start, res.status, res.message))
        threads = [threading.Thread(target=one, args=(i,)) for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return results

    def test_get_is_cached_per_proxy(self):
        for proxy in ('http://p1:1', 'http://p2:1', 'http://p1:1'):
            self.ok(url='http://a/', proxy={'url': proxy})
        self.assertEqual(2, len(self.calls))

    def test_post_is_never_cached(self):
        for _ in range(2):
            self.ok(cmd='request.post', url='http://a/', postData='a=1')
        self.assertEqual(2, len(self.calls))

    def test_page_specific_requests_skip_cache(self):
        self.ok(url='http://a/')
        self.ok(url='http://a/', returnScreenshot=True)
        self.ok(url='http://a/', cookies=[{'name': 'x', 'value': 'y'}])
        self.assertEqual(3, len(self.calls))

    def test_url_is_mandatory(self):
        for cmd in ('request.get', 'request.post'):
            self.assertIn("'url' is mandatory", self.request(cmd=cmd).message)

    def test_cap_queues_requests(self):
        self.delay = 0.3
        self.assertEqual([STATUS_OK] * 6, [r[1] for r in self.burst(6, 10000)])
        self.assertEqual(0, service._metrics['active_solves'])

    def test_queueing_counts_against_timeout(self):
        self.delay = 1.5
        results = self.burst(4, 2000)
        self.assertLess(max(r[0] for r in results), 2.5)
        self.assertEqual(2, sum(r[1] == STATUS_OK for r in results))

    def test_interrupted_navigation_is_retried(self):
        cases = (('ERR_CERT_VERIFIER_CHANGED', False, 2), ('ERR_CERT_VERIFIER_CHANGED', True, 2),
                 ('ERR_NETWORK_CHANGED', False, 2), ('ERR_NETWORK_CHANGED', True, 1),
                 ('ERR_NAME_NOT_RESOLVED', False, 1))
        for code, via_form, expected in cases:
            once = mock.AsyncMock(side_effect=[Exception('net::' + code), None])
            with mock.patch.object(page, '_navigate_once', once):
                try:
                    asyncio.run(page.navigate(None, 'http://a/', via_form))
                except Exception:
                    self.assertEqual(1, expected, code)
            self.assertEqual(expected, once.await_count, (code, via_form))

    def test_user_agent_failure_keeps_cause(self):
        async def broken(proxy=None):
            raise RuntimeError('no chrome')
        with mock.patch.object(utils, 'get_browser', broken), mock.patch.object(utils, 'USER_AGENT', None):
            with self.assertRaisesRegex(Exception, 'User-Agent. no chrome'):
                utils.get_user_agent()


if __name__ == '__main__':
    unittest.main()
