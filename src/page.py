"""Page navigation and inspection helpers on raw CDP.

These replace nodriver's Tab.get / get_content / query_selector / cookies helpers, because:
  * Tab.get does not wait for the page to load and discards navigation errors,
  * the DOM helpers download the whole DOM tree on every call and race with navigations,
  * the typed cookie parser breaks whenever Chrome drops a field nodriver expects.
"""
import asyncio
import json
import logging
import time

from nodriver.core.connection import ProtocolException

POLL_INTERVAL = 0.1
# The document is fully parsed but some subresource is still loading: stop waiting after this.
SUBRESOURCE_GRACE = 10
# Not real failures: a download / 204 response, and an HTTP error response with an empty body.
TOLERATED_ERRORS = ('ERR_ABORTED', 'ERR_HTTP_RESPONSE_CODE_FAILURE', 'HTTP ERROR')
# Chrome aborts connections when it reloads its certificate settings, which happens right after launch.
# That is during the TLS handshake, before anything is sent, so repeating even a POST is safe.
RETRY_ERRORS = ('ERR_CERT_VERIFIER_CHANGED',)
# These may hit a request that was already sent, so only repeat plain page loads.
RETRY_GET_ERRORS = RETRY_ERRORS + ('ERR_NETWORK_CHANGED',)
MAX_ATTEMPTS = 4


def cdp(method: str, **params):
    """Untyped CDP command; returns the raw result dict."""
    return (yield {'method': method, 'params': params})


async def js(tab, expression: str):
    """Evaluate JavaScript and return its value, retrying while a navigation swaps the context."""
    for attempt in range(50):
        try:
            result = await tab.send(cdp('Runtime.evaluate', expression=expression, returnByValue=True))
        except ProtocolException as e:
            text = str(e).lower()
            if attempt < 49 and ('context' in text or 'navigated' in text):
                await asyncio.sleep(POLL_INTERVAL)
                continue
            raise
        if 'exceptionDetails' in result:
            raise Exception('JavaScript error: ' + str(result['exceptionDetails'].get('text')))
        return result['result'].get('value')


async def title(tab) -> str:
    return await js(tab, 'document.title') or ''


async def content(tab) -> str:
    return await js(tab, """(() => {
        const type = document.doctype ? new XMLSerializer().serializeToString(document.doctype) : '';
        return type + (document.documentElement ? document.documentElement.outerHTML : '');
    })()""") or ''


async def find_selector(tab, selectors):
    """Return the first of `selectors` present in the page, or None."""
    return await js(tab, f'{json.dumps(list(selectors))}.find(s => document.querySelector(s)) || null')


async def get_cookies(tab) -> list:
    result = await tab.send(cdp('Storage.getCookies'))
    return [
        {
            'name': c['name'],
            'value': c['value'],
            'domain': c.get('domain', ''),
            'path': c.get('path', '/'),
            'expires': c.get('expires') or -1,
            'httpOnly': c.get('httpOnly', False),
            'secure': c.get('secure', False),
            'sameSite': c.get('sameSite', 'None'),
        }
        for c in result['cookies']
    ]


async def _main_frame(tab) -> dict:
    return (await tab.send(cdp('Page.getFrameTree')))['frameTree']['frame']


def _raise_net_error(code: str, url: str):
    if any(t in code for t in TOLERATED_ERRORS):
        logging.warning('Navigation to %s ended with %s', url, code)
        return
    if not code.startswith('net::'):
        code = 'net::' + code
    raise Exception(f'Message: unknown error: {code}')


async def wait_ready(tab):
    """Wait until the current document is loaded. Bounded only by the caller's timeout while the
    HTML itself is still arriving, so a partial page is never returned as a success."""
    parsed_at = None
    while True:
        state = await js(tab, 'document.readyState')
        if state == 'complete':
            return
        if state == 'interactive':
            parsed_at = parsed_at or time.monotonic()
            if time.monotonic() - parsed_at > SUBRESOURCE_GRACE:
                logging.debug('Page parsed but still loading subresources, continuing')
                return
        else:
            parsed_at = None
        await asyncio.sleep(POLL_INTERVAL)


async def navigate(tab, url: str, via_form: bool = False):
    """Open `url` and wait for it to load, repeating attempts that Chrome itself interrupted."""
    retryable = RETRY_ERRORS if via_form else RETRY_GET_ERRORS
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            return await _navigate_once(tab, url, via_form)
        except Exception as e:
            if attempt == MAX_ATTEMPTS or not any(code in str(e) for code in retryable):
                raise
            logging.debug('Navigation interrupted, retrying: %s', e)
            await asyncio.sleep(0.5)


async def _navigate_once(tab, url: str, via_form: bool):
    """Open `url` and wait for it to load. Raises if the browser could not reach it.
    With `via_form`, `url` is a data: page that submits itself; wait for the page it leads to."""
    previous = (await _main_frame(tab)).get('loaderId')
    result = await tab.send(cdp('Page.navigate', url=url))
    if result.get('errorText'):
        _raise_net_error(result['errorText'], url)
        return
    if not result.get('loaderId'):
        return  # same-document navigation (#fragment)

    while True:
        frame = await _main_frame(tab)
        if frame.get('loaderId') != previous and not (via_form and frame['url'].startswith('data:')):
            break
        await asyncio.sleep(POLL_INTERVAL)

    if frame.get('unreachableUrl'):
        await wait_ready(tab)
        # A form submission reports no error over CDP; read it from Chrome's error page
        code = await js(tab, "(typeof loadTimeDataRaw !== 'undefined' && loadTimeDataRaw.errorCode) "
                             "|| 'ERR_FAILED'")
        if code.startswith('DNS_PROBE'):
            code = 'ERR_NAME_NOT_RESOLVED'
        _raise_net_error(code, frame['unreachableUrl'])
        return
    await wait_ready(tab)
