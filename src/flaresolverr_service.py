import asyncio
import logging
import os
import platform
import threading
import time
from datetime import timedelta
from html import escape
from urllib.parse import unquote, quote, urlparse

import nodriver.cdp.input_ as cdp_input
import nodriver.cdp.network as cdp_network
import nodriver.cdp.page as cdp_page
import nodriver.cdp.storage as cdp_storage
from nodriver.cdp.network import CookieParam

import page
import utils
from captcha_solvers import get_solver
from dtos import (STATUS_ERROR, STATUS_OK, ChallengeResolutionResultT,
                  ChallengeResolutionT, HealthResponse, IndexResponse,
                  V1RequestBase, V1ResponseBase)
from sessions import SessionsStorage

ACCESS_DENIED_TITLES = [
    # Cloudflare
    'Access denied',
    # Cloudflare http://bitturk.net/ Firefox
    'Attention Required! | Cloudflare'
]
ACCESS_DENIED_SELECTORS = [
    # Cloudflare
    'div.cf-error-title span.cf-code-label span',
    # Cloudflare http://bitturk.net/ Firefox
    '#cf-error-details div.cf-error-overview h1'
]
CHALLENGE_TITLES = [
    # Cloudflare
    'Just a moment...',
    # DDoS-GUARD
    'DDoS-Guard'
]
CHALLENGE_SELECTORS = [
    # Cloudflare
    '#cf-challenge-running', '.ray_id', '.attack-box', '#cf-please-wait',
    '#challenge-spinner', '#trk_jschal_js', '#turnstile-wrapper', '.lds-ring',
    # Newer Cloudflare
    '#challenge-stage', '#challenge-body-text', 'div.cf-browser-verification',
    # Turnstile iframe
    'iframe[src*="challenges.cloudflare.com"]',
    # Custom CloudFlare for EbookParadijs, Film-Paleis, MuziekFabriek and Puur-Hollands
    'td.info #js_info',
    # Fairlane / pararius.com
    'div.vc div.text-box h2'
]

TURNSTILE_SELECTORS = [
    "input[name='cf-turnstile-response']",
    'iframe[src*="challenges.cloudflare.com"]',
    '#turnstile-wrapper',
    '.cf-turnstile',
]

SHORT_TIMEOUT = 1
SESSIONS_STORAGE = SessionsStorage()
SOLVE_WAIT = int(os.environ.get('SOLVE_WAIT', '0'))
# Exit the solve loop this many seconds before the hard maxTimeout, so we can
# raise a *classified* failure reason instead of an opaque "Timeout after Ns".
CHALLENGE_SOLVE_MARGIN = 3

# Challenge types (for logging + failure classification, not for the break logic).
CHALLENGE_TYPE_JS = 'js'
CHALLENGE_TYPE_TURNSTILE = 'turnstile'
CHALLENGE_TYPE_DDOS_GUARD = 'ddos_guard'
CHALLENGE_TYPE_HUMAN_CHECK = 'human_check'

# Cookie cache
cookie_cache = {}  # { (domain, proxy): { cookies, timestamp, user_agent } }
CACHE_TTL = int(os.environ.get('COOKIE_CACHE_TTL', '1800'))  # 30 min default

# Concurrency cap: how many real browser solves may run at once. Excess requests
# wait (up to their own maxTimeout) for a free slot instead of all launching Chrome
# and starving each other into timeouts. A solve uses ~3 cores + ~0.5 GB, so the
# default is ~1 per 3 cores (min 1). Override with MAX_CONCURRENT_SOLVES; 0 disables
# the cap (legacy unbounded behaviour). Cache hits never consume a slot.
_cpu = os.cpu_count() or 3
MAX_CONCURRENT_SOLVES = int(os.environ.get('MAX_CONCURRENT_SOLVES', str(max(1, _cpu // 3))))
_solve_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_SOLVES) if MAX_CONCURRENT_SOLVES > 0 else None
_concurrency_lock = threading.Lock()

# Lightweight in-memory metrics for the /stats dashboard (reset on restart).
_MAX_RECENT_FAILURES = 25
_metrics = {
    'started_at': time.time(),
    'requests': 0,
    'cache_hits': 0,
    'solved': 0,
    'no_challenge': 0,
    'failed': 0,
    'failure_reasons': {},   # reason tag -> count
    'recent_failures': [],   # newest first: {time, url, reason, message}
    'active_solves': 0,      # browser solves running right now
    'peak_concurrent': 0,    # high-water mark of concurrent solves
}

# Human-readable labels for the failure reason tags emitted by the solve loop.
FAILURE_REASON_LABELS = {
    'ip_banned': 'IP banned / blocked by Cloudflare',
    'captcha_required': 'Interactive Turnstile, no solver configured',
    'turnstile_unsolved': 'Turnstile not solved in time',
    'ddos_guard': 'DDoS-Guard not cleared',
    'human_check': 'Site asks for a human check (checkbox)',
    'js_timeout': 'JS challenge did not clear (IP/fingerprint?)',
    'busy': 'Solver at capacity (no free slot)',
    'timeout': 'Timed out',
    'error': 'Error',
}


def _extract_failure_reason(message: str) -> str:
    """Pull the [tag] a failed solve embeds in its message; fall back by keyword."""
    import re
    m = re.search(r'\[(\w+)\]', message or '')
    if m and m.group(1) in FAILURE_REASON_LABELS:
        return m.group(1)
    low = (message or '').lower()
    if 'timeout' in low:
        return 'timeout'
    if 'banned' in low or 'blocked' in low:
        return 'ip_banned'
    return 'error'


def record_outcome(res, url: str = None) -> None:
    """Classify a /v1 response for the stats dashboard. Never raises."""
    try:
        _metrics['requests'] += 1
        status = getattr(res, 'status', None)
        message = (getattr(res, 'message', '') or '')
        low = message.lower()
        if status != STATUS_OK:
            _metrics['failed'] += 1
            reason = _extract_failure_reason(message)
            _metrics['failure_reasons'][reason] = _metrics['failure_reasons'].get(reason, 0) + 1
            _metrics['recent_failures'].insert(0, {
                'time': int(time.time()),
                'url': url or '',
                'reason': reason,
                'message': message[:200],
            })
            del _metrics['recent_failures'][_MAX_RECENT_FAILURES:]
        elif '(cached)' in low:
            _metrics['cache_hits'] += 1
        elif 'solved' in low:
            _metrics['solved'] += 1
        else:
            _metrics['no_challenge'] += 1
    except Exception:
        pass


def get_stats() -> dict:
    """Snapshot of metrics + versions for the dashboard."""
    return {
        'flaresolverr_version': utils.get_flaresolverr_version(),
        'chrome_version': utils.get_chrome_version(),
        'nodriver_version': utils.get_nodriver_version(),
        'uptime_seconds': int(time.time() - _metrics['started_at']),
        'cache_size': len(cookie_cache),
        'cache_ttl_seconds': CACHE_TTL,
        'max_concurrent': MAX_CONCURRENT_SOLVES,
        'active_solves': _metrics['active_solves'],
        'peak_concurrent': _metrics['peak_concurrent'],
        'requests': _metrics['requests'],
        'cache_hits': _metrics['cache_hits'],
        'solved': _metrics['solved'],
        'no_challenge': _metrics['no_challenge'],
        'failed': _metrics['failed'],
        'failure_reasons': dict(_metrics['failure_reasons']),
        'recent_failures': list(_metrics['recent_failures'][:15]),
    }

_captcha_solver = None


def _get_captcha_solver():
    global _captcha_solver
    if _captcha_solver is None:
        _captcha_solver = get_solver()
    return _captcha_solver


def _cache_key(req: V1RequestBase):
    # Clearance is tied to the exit IP, so cookies obtained through one proxy are useless for another.
    proxy = req.proxy or {}
    return urlparse(req.url).netloc, proxy.get('url'), proxy.get('username')


def _get_cached_cookies(req: V1RequestBase):
    # Requests that need a real page visit can't be answered from the cache
    if req.session or req.cookies or req.returnScreenshot or req.tabs_till_verify is not None:
        return None
    entry = cookie_cache.get(_cache_key(req))
    if entry and time.time() - entry['timestamp'] < CACHE_TTL:
        return entry
    return None


def _cache_cookies(req: V1RequestBase, cookies, user_agent):
    # Sessions and caller-supplied cookies are private to that caller
    if CACHE_TTL <= 0 or not cookies or req.session or req.cookies:
        return
    cookie_cache[_cache_key(req)] = {
        'cookies': cookies,
        'user_agent': user_agent,
        'timestamp': time.time()
    }


def test_browser_installation():
    logging.info("Testing web browser installation...")
    logging.info("Platform: " + platform.platform())

    chrome_exe_path = utils.get_chrome_exe_path()
    if chrome_exe_path is None:
        logging.warning("Chrome / Chromium path not detected, nodriver will attempt auto-detection.")
    else:
        logging.info("Chrome / Chromium path: " + chrome_exe_path)

    logging.info("Launching web browser...")
    user_agent = utils.get_user_agent()
    logging.info("FlareSolverr User-Agent: " + user_agent)
    logging.info("Test successful!")


def index_endpoint() -> IndexResponse:
    res = IndexResponse({})
    res.msg = "FlareSolverr is ready!"
    res.version = utils.get_flaresolverr_version()
    res.userAgent = utils.get_user_agent()
    return res


def health_endpoint() -> HealthResponse:
    res = HealthResponse({})
    res.status = STATUS_OK
    return res


def controller_v1_endpoint(req: V1RequestBase) -> V1ResponseBase:
    start_ts = int(time.time() * 1000)
    logging.info(f"Incoming request => POST /v1 body: {utils.object_to_dict(req)}")
    res: V1ResponseBase
    try:
        res = _controller_v1_handler(req)
    except Exception as e:
        res = V1ResponseBase({})
        res.__error_500__ = True
        res.status = STATUS_ERROR
        res.message = "Error: " + str(e)
        logging.error(res.message)

    res.startTimestamp = start_ts
    res.endTimestamp = int(time.time() * 1000)
    res.version = utils.get_flaresolverr_version()
    logging.debug(f"Response => POST /v1 body: {utils.object_to_dict(res)}")
    logging.info(f"Response in {(res.endTimestamp - res.startTimestamp) / 1000} s")
    return res


def _controller_v1_handler(req: V1RequestBase) -> V1ResponseBase:
    # do some validations
    if req.cmd is None:
        raise Exception("Request parameter 'cmd' is mandatory.")
    if req.headers is not None:
        logging.warning("Request parameter 'headers' was removed in FlareSolverr v2.")
    if req.userAgent is not None:
        logging.warning("Request parameter 'userAgent' was removed in FlareSolverr v2.")

    # set default values
    if req.maxTimeout is None or int(req.maxTimeout) < 1:
        req.maxTimeout = 60000

    # execute the command
    res: V1ResponseBase
    if req.cmd == 'sessions.create':
        res = _cmd_sessions_create(req)
    elif req.cmd == 'sessions.list':
        res = _cmd_sessions_list(req)
    elif req.cmd == 'sessions.destroy':
        res = _cmd_sessions_destroy(req)
    elif req.cmd == 'request.get':
        res = _cmd_request_get(req)
    elif req.cmd == 'request.post':
        res = _cmd_request_post(req)
    else:
        raise Exception(f"Request parameter 'cmd' = '{req.cmd}' is invalid.")

    return res


def _cmd_request_get(req: V1RequestBase) -> V1ResponseBase:
    # do some validations
    if req.url is None:
        raise Exception("Request parameter 'url' is mandatory in 'request.get' command.")
    if req.postData is not None:
        raise Exception("Cannot use 'postBody' when sending a GET request.")
    if req.returnRawHtml is not None:
        logging.warning("Request parameter 'returnRawHtml' was removed in FlareSolverr v2.")
    if req.download is not None:
        logging.warning("Request parameter 'download' was removed in FlareSolverr v2.")

    # Check cookie cache
    cached = _get_cached_cookies(req)
    if cached:
        logging.info("Returning cached cookies for %s", urlparse(req.url).netloc)
        res = V1ResponseBase({})
        res.status = STATUS_OK
        res.message = "Challenge not detected! (cached)"
        challenge_res = ChallengeResolutionResultT({})
        challenge_res.url = req.url
        challenge_res.status = 200
        challenge_res.cookies = cached['cookies']
        challenge_res.userAgent = cached['user_agent']
        res.solution = challenge_res
        return res

    challenge_res = _resolve_challenge(req, 'GET')
    res = V1ResponseBase({})
    res.status = challenge_res.status
    res.message = challenge_res.message
    res.solution = challenge_res.result

    # Cache cookies on success
    if challenge_res.status == STATUS_OK and challenge_res.result:
        _cache_cookies(req, challenge_res.result.cookies, challenge_res.result.userAgent)

    return res


def _cmd_request_post(req: V1RequestBase) -> V1ResponseBase:
    # do some validations
    if req.url is None:
        raise Exception("Request parameter 'url' is mandatory in 'request.post' command.")
    if req.postData is None:
        raise Exception("Request parameter 'postData' is mandatory in 'request.post' command.")
    if req.returnRawHtml is not None:
        logging.warning("Request parameter 'returnRawHtml' was removed in FlareSolverr v2.")
    if req.download is not None:
        logging.warning("Request parameter 'download' was removed in FlareSolverr v2.")

    # Never answered from the cache: the POST itself has to reach the server
    challenge_res = _resolve_challenge(req, 'POST')
    res = V1ResponseBase({})
    res.status = challenge_res.status
    res.message = challenge_res.message
    res.solution = challenge_res.result

    # Cache cookies on success
    if challenge_res.status == STATUS_OK and challenge_res.result:
        _cache_cookies(req, challenge_res.result.cookies, challenge_res.result.userAgent)

    return res


def _cmd_sessions_create(req: V1RequestBase) -> V1ResponseBase:
    logging.debug("Creating new session...")

    session, fresh = SESSIONS_STORAGE.create(session_id=req.session, proxy=req.proxy)
    session_id = session.session_id

    if not fresh:
        return V1ResponseBase({
            "status": STATUS_OK,
            "message": "Session already exists.",
            "session": session_id
        })

    return V1ResponseBase({
        "status": STATUS_OK,
        "message": "Session created successfully.",
        "session": session_id
    })


def _cmd_sessions_list(req: V1RequestBase) -> V1ResponseBase:
    session_ids = SESSIONS_STORAGE.session_ids()

    return V1ResponseBase({
        "status": STATUS_OK,
        "message": "",
        "sessions": session_ids
    })


def _cmd_sessions_destroy(req: V1RequestBase) -> V1ResponseBase:
    session_id = req.session
    existed = SESSIONS_STORAGE.destroy(session_id)

    if not existed:
        raise Exception("The session doesn't exist.")

    return V1ResponseBase({
        "status": STATUS_OK,
        "message": "The session has been removed."
    })


def _resolve_challenge(req: V1RequestBase, method: str) -> ChallengeResolutionT:
    timeout = int(req.maxTimeout) / 1000
    # Queueing and browser start-up count against the caller's budget too
    deadline = time.time() + timeout

    # Concurrency cap: wait up to the request's own budget for a free solve slot.
    # This keeps a burst from launching N Chromes at once and starving them all
    # into timeouts; excess requests queue, and only give up if no slot frees in time.
    if _solve_semaphore is not None:
        if not _solve_semaphore.acquire(timeout=timeout):
            raise Exception(
                '[busy] Solver at capacity (MAX_CONCURRENT_SOLVES=%d); no free slot '
                'within the request budget. Raise the cap or add CPU if this recurs.'
                % MAX_CONCURRENT_SOLVES)
    with _concurrency_lock:
        _metrics['active_solves'] += 1
        if _metrics['active_solves'] > _metrics['peak_concurrent']:
            _metrics['peak_concurrent'] = _metrics['active_solves']

    browser, tab = None, None
    try:
        if req.session:
            session_id = req.session
            ttl = timedelta(minutes=req.session_ttl_minutes) if req.session_ttl_minutes else None
            session, fresh = SESSIONS_STORAGE.get(session_id, ttl)

            if fresh:
                logging.debug(f"new session created to perform the request (session_id={session_id})")
            else:
                logging.debug(f"existing session is used to perform the request (session_id={session_id}, "
                              f"lifetime={str(session.lifetime())}, ttl={str(ttl)})")

            browser = session.browser
            tab = session.tab
        else:
            browser, tab = utils.run_async(utils.get_browser(req.proxy))
            logging.debug('New browser instance created to perform the request')
        # Resolve it here: the lookup blocks, so it must not first happen inside the event loop
        utils.get_user_agent()
        return utils.run_async(_evil_logic_async(req, browser, tab, method, deadline),
                               timeout=max(0.001, deadline - time.time()))
    except (asyncio.TimeoutError, TimeoutError):
        raise Exception(f'Error solving the challenge. Timeout after {timeout} seconds.')
    except Exception as e:
        raise Exception('Error solving the challenge. ' + str(e).replace('\n', '\\n'))
    finally:
        if not req.session and browser is not None:
            utils.run_async(utils.close_browser(browser))
            logging.debug('A used browser instance has been destroyed')
        with _concurrency_lock:
            _metrics['active_solves'] -= 1
        if _solve_semaphore is not None:
            _solve_semaphore.release()


async def click_verify_async(tab, num_tabs: int = 1):
    try:
        logging.debug("Try to find the Cloudflare verify checkbox...")
        await asyncio.sleep(5)
        for _ in range(num_tabs):
            await tab.send(cdp_input.dispatch_key_event(
                type_="keyDown", key="Tab", code="Tab",
                windows_virtual_key_code=9, native_virtual_key_code=9
            ))
            await tab.send(cdp_input.dispatch_key_event(
                type_="keyUp", key="Tab", code="Tab",
                windows_virtual_key_code=9, native_virtual_key_code=9
            ))
            await asyncio.sleep(0.1)
        await asyncio.sleep(1)
        await tab.send(cdp_input.dispatch_key_event(
            type_="keyDown", key=" ", code="Space",
            windows_virtual_key_code=32, native_virtual_key_code=32
        ))
        await tab.send(cdp_input.dispatch_key_event(
            type_="keyUp", key=" ", code="Space",
            windows_virtual_key_code=32, native_virtual_key_code=32
        ))
        logging.debug(f"Cloudflare verify checkbox clicked after {num_tabs} tabs!")
    except Exception:
        logging.debug("Cloudflare verify checkbox not found on the page.")

    # Try to find and click the "Verify you are human" button
    try:
        logging.debug("Try to find the Cloudflare 'Verify you are human' button...")
        button = await tab.find("Verify you are human", best_match=True)
        if button:
            await button.click()
            logging.debug("The Cloudflare 'Verify you are human' button found and clicked!")
    except Exception:
        logging.debug("The Cloudflare 'Verify you are human' button not found on the page.")

    await asyncio.sleep(2)


async def _get_turnstile_token_async(tab, tabs: int):
    token_value = await tab.evaluate(
        "document.querySelector(\"input[name='cf-turnstile-response']\")?.value || ''"
    )
    current_value = token_value

    while True:
        await click_verify_async(tab, num_tabs=tabs)
        token_value = await tab.evaluate(
            "document.querySelector(\"input[name='cf-turnstile-response']\")?.value || ''"
        )
        if token_value and token_value != current_value:
            logging.info(f"Turnstile token: {token_value}")
            return token_value

        logging.debug("Failed to extract token, possibly click failed")

        # Reset focus
        await tab.evaluate("""
            let el = document.createElement('button');
            el.style.position='fixed';
            el.style.top='0';
            el.style.left='0';
            document.body.prepend(el);
            el.focus();
        """)
        await asyncio.sleep(1)


async def _resolve_turnstile_captcha_async(req: V1RequestBase, browser, tab):
    turnstile_token = None

    # Try API-based solver first if configured
    solver = _get_captcha_solver()
    if solver.__class__.__name__ != 'NoOpSolver':
        try:
            sitekey = await tab.evaluate(
                "document.querySelector('.cf-turnstile')?.getAttribute('data-sitekey') || "
                "document.querySelector('[data-sitekey]')?.getAttribute('data-sitekey') || ''"
            )
            if sitekey:
                logging.info("Attempting API-based Turnstile solve with sitekey: %s", sitekey)
                token = await solver.solve_turnstile(sitekey, req.url)
                if token:
                    # Inject the token
                    await tab.evaluate(
                        f"document.querySelector(\"input[name='cf-turnstile-response']\").value = '{token}'"
                    )
                    # Try to submit the form
                    await tab.evaluate(
                        "document.querySelector('form')?.submit()"
                    )
                    await asyncio.sleep(2)
                    return token
        except Exception as e:
            logging.debug("API-based Turnstile solve failed: %s", str(e))

    # Fall back to click-based solving
    if req.tabs_till_verify is not None:
        logging.debug(f'Navigating to... {req.url} in order to pass the turnstile challenge')
        await page.navigate(tab, req.url)

        selector = await page.find_selector(tab, TURNSTILE_SELECTORS)
        if selector:
            logging.info("Turnstile challenge detected. Selector found: " + selector)
            turnstile_token = await _get_turnstile_token_async(tab=tab, tabs=req.tabs_till_verify)
        else:
            logging.debug('Turnstile challenge not found')

    return turnstile_token


async def _classify_challenge(tab, page_title) -> str:
    """Best-effort label for the challenge currently on the page (diagnostics only,
    never used for the solved/not-solved decision)."""
    if page_title and page_title.strip().lower() == 'ddos-guard':
        return CHALLENGE_TYPE_DDOS_GUARD
    # A blocking Turnstile widget (iframe / wrapper) — not the response input,
    # which lingers after a solve.
    if await page.find_selector(tab, ('iframe[src*="challenges.cloudflare.com"]', '#turnstile-wrapper',
                                      '.cf-turnstile')):
        return CHALLENGE_TYPE_TURNSTILE
    return CHALLENGE_TYPE_JS


async def _classify_unsolved(tab) -> str:
    """Like _classify_challenge, for a challenge that is still on the page when time runs out."""
    challenge_type = await _classify_challenge(tab, await page.title(tab))
    # Cloudflare hides the checkbox itself in a closed shadow root, but its response field is visible
    if challenge_type == CHALLENGE_TYPE_JS and await page.find_selector(
            tab, ("input[name='cf-turnstile-response']",)):
        return CHALLENGE_TYPE_HUMAN_CHECK
    return challenge_type


def _raise_unsolved(challenge_type: str, has_solver: bool):
    """Raise a tagged, human-readable exception describing why a solve timed out.
    The [tag] is parsed back out for the /stats failure breakdown."""
    if challenge_type == CHALLENGE_TYPE_TURNSTILE:
        if has_solver:
            raise Exception("[turnstile_unsolved] Turnstile/managed challenge was not solved "
                            "within the time budget (the configured CAPTCHA solver did not return a token).")
        raise Exception("[captcha_required] Interactive Turnstile challenge is present and no CAPTCHA "
                        "solver is configured. Set CAPTCHA_SOLVER and CAPTCHA_API_KEY to handle this tier.")
    if challenge_type == CHALLENGE_TYPE_DDOS_GUARD:
        raise Exception("[ddos_guard] DDoS-Guard challenge did not clear within the time budget.")
    if challenge_type == CHALLENGE_TYPE_HUMAN_CHECK:
        raise Exception("[human_check] The site is asking to verify that a human is present (checkbox) "
                        "and this was not passed within the time budget.")
    raise Exception("[js_timeout] Cloudflare JS challenge did not clear within the time budget "
                    "(commonly IP reputation or a browser-fingerprint mismatch, not necessarily a bug).")


async def _evil_logic_async(req: V1RequestBase, browser, tab, method: str,
                            deadline: float) -> ChallengeResolutionT:
    # Stop solving a little before the hard limit, so failures report *why* instead of an opaque
    # "Timeout after Ns".
    solve_deadline = deadline - min(CHALLENGE_SOLVE_MARGIN, int(req.maxTimeout) / 1000 * 0.2)
    res = ChallengeResolutionT({})
    res.status = STATUS_OK
    res.message = ""

    # Optionally block resources like images/css/fonts using CDP
    disable_media = utils.get_config_disable_media()
    if req.disableMedia is not None:
        disable_media = req.disableMedia
    if disable_media:
        block_urls = [
            "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.bmp", "*.svg", "*.ico",
            "*.PNG", "*.JPG", "*.JPEG", "*.GIF", "*.WEBP", "*.BMP", "*.SVG", "*.ICO",
            "*.tiff", "*.tif", "*.jpe", "*.apng", "*.avif", "*.heic", "*.heif",
            "*.TIFF", "*.TIF", "*.JPE", "*.APNG", "*.AVIF", "*.HEIC", "*.HEIF",
            "*.css", "*.CSS",
            "*.woff", "*.woff2", "*.ttf", "*.otf", "*.eot",
            "*.WOFF", "*.WOFF2", "*.TTF", "*.OTF", "*.EOT"
        ]
        try:
            logging.debug("Network.setBlockedURLs: %s", block_urls)
            await tab.send(cdp_network.enable())
            await tab.send(cdp_network.set_blocked_ur_ls(urls=block_urls))
        except Exception:
            logging.debug("Network.setBlockedURLs failed or unsupported")

    # Navigate to the page
    logging.debug(f"Navigating to... {req.url}")
    turnstile_token = None

    if method == "POST":
        await _post_request_async(req, tab)
    else:
        if req.tabs_till_verify is None:
            await page.navigate(tab, req.url)
        else:
            try:
                turnstile_token = await asyncio.wait_for(
                    _resolve_turnstile_captcha_async(req, browser, tab), max(0.1, solve_deadline - time.time()))
            except asyncio.TimeoutError:
                final_type = await _classify_unsolved(tab)
                _raise_unsolved(final_type, _get_captcha_solver().__class__.__name__ != 'NoOpSolver')

    # Set cookies if required
    if req.cookies is not None and len(req.cookies) > 0:
        logging.debug('Setting cookies...')
        try:
            cookie_params = [
                CookieParam(
                    name=cookie['name'],
                    value=cookie['value'],
                    # Without a domain Chrome needs the URL to know where the cookie belongs
                    url=None if cookie.get('domain') else req.url,
                    domain=cookie.get('domain') or None,
                    path=cookie.get('path', '/'),
                )
                for cookie in req.cookies
            ]
            await tab.send(cdp_storage.set_cookies(cookie_params))
        except Exception as e:
            logging.warning("Failed to set cookies: %s", str(e))
        # Reload the page
        if method == 'POST':
            await _post_request_async(req, tab)
        else:
            await page.navigate(tab, req.url)

    # Wait for the page
    if utils.get_config_log_html():
        logging.debug(f"Response HTML:\n{await page.content(tab)}")
    page_title = await page.title(tab)

    # Find access denied titles
    for title in ACCESS_DENIED_TITLES:
        if page_title and page_title.startswith(title):
            raise Exception('[ip_banned] Cloudflare has blocked this request. '
                            'Probably your IP is banned for this site, check in your web browser.')
    # Find access denied selectors
    if await page.find_selector(tab, ACCESS_DENIED_SELECTORS):
        raise Exception('[ip_banned] Cloudflare has blocked this request. '
                        'Probably your IP is banned for this site, check in your web browser.')

    # Find challenge by title
    challenge_found = False
    for title in CHALLENGE_TITLES:
        if page_title and title.lower() == page_title.lower():
            challenge_found = True
            logging.info("Challenge detected. Title found: " + page_title)
            break
    if not challenge_found:
        # Find challenge by selectors
        selector = await page.find_selector(tab, CHALLENGE_SELECTORS)
        if selector:
            challenge_found = True
            logging.info("Challenge detected. Selector found: " + selector)

    attempt = 0
    if challenge_found:
        solver = _get_captcha_solver()
        has_solver = solver.__class__.__name__ != 'NoOpSolver'
        challenge_type = await _classify_challenge(tab, page_title)
        logging.info("Challenge type: %s", challenge_type)
        while True:
            attempt += 1

            # Timed out without clearing -> raise a specific, tagged reason
            if time.time() >= solve_deadline:
                final_type = await _classify_unsolved(tab)
                _raise_unsolved(final_type, has_solver)

            logging.debug("Waiting for challenge to be solved (attempt %d, type=%s)...", attempt, challenge_type)

            await asyncio.sleep(SHORT_TIMEOUT)

            # Check if title has changed
            current_title = await page.title(tab)
            title_changed = True
            for title in CHALLENGE_TITLES:
                if current_title and title.lower() == current_title.lower():
                    title_changed = False
                    break

            # Solved once the selectors have disappeared too
            if title_changed and not await page.find_selector(tab, CHALLENGE_SELECTORS):
                break

            # Click verify if stuck
            try:
                await asyncio.wait_for(click_verify_async(tab), max(0.1, solve_deadline - time.time()))
            except asyncio.TimeoutError:
                continue

            # Check for Turnstile and try API solve
            if attempt % 3 == 0 and has_solver:
                try:
                    sitekey = await tab.evaluate(
                        "document.querySelector('.cf-turnstile')?.getAttribute('data-sitekey') || "
                        "document.querySelector('[data-sitekey]')?.getAttribute('data-sitekey') || ''"
                    )
                    if sitekey:
                        token = await asyncio.wait_for(solver.solve_turnstile(sitekey, req.url),
                                                       max(0.1, solve_deadline - time.time()))
                        if token:
                            await tab.evaluate(
                                f"document.querySelector(\"input[name='cf-turnstile-response']\").value = '{token}'"
                            )
                            await tab.evaluate("document.querySelector('form')?.submit()")
                            await asyncio.sleep(2)
                            turnstile_token = token
                except Exception:
                    pass

        # Wait for redirect
        logging.debug("Waiting for redirect")
        await asyncio.sleep(SHORT_TIMEOUT)
        await page.wait_ready(tab)

        # Post-solve wait
        if SOLVE_WAIT > 0:
            logging.debug("Post-solve wait: %d seconds", SOLVE_WAIT)
            await asyncio.sleep(SOLVE_WAIT)

        logging.info("Challenge solved! (type=%s)", challenge_type)
        res.message = "Challenge solved!"
    else:
        logging.info("Challenge not detected!")
        res.message = "Challenge not detected!"

    challenge_res = ChallengeResolutionResultT({})
    challenge_res.url = await page.js(tab, "window.location.href")
    challenge_res.status = 200

    challenge_res.cookies = await page.get_cookies(tab)
    challenge_res.userAgent = utils.get_user_agent()
    challenge_res.turnstile_token = turnstile_token

    if not req.returnOnlyCookies:
        challenge_res.headers = {}

        if req.waitInSeconds and req.waitInSeconds > 0:
            logging.info("Waiting " + str(req.waitInSeconds) + " seconds before returning the response...")
            await asyncio.sleep(req.waitInSeconds)

        challenge_res.response = await page.content(tab)

    if req.returnScreenshot:
        try:
            challenge_res.screenshot = await tab.send(cdp_page.capture_screenshot())
        except Exception as e:
            logging.debug("Error taking screenshot: %s", str(e))
            challenge_res.screenshot = None

    res.result = challenge_res
    return res


async def _post_request_async(req: V1RequestBase, tab):
    post_form = f'<form id="hackForm" action="{escape(req.url)}" method="POST">'
    query_string = req.postData if req.postData and req.postData[0] != '?' else req.postData[1:] if req.postData else ''
    pairs = query_string.split('&')
    for pair in pairs:
        parts = pair.split('=', 1)
        try:
            name = unquote(parts[0])
        except Exception:
            name = parts[0]
        if name == 'submit':
            continue
        try:
            value = unquote(parts[1]) if len(parts) > 1 else ''
        except Exception:
            value = parts[1] if len(parts) > 1 else ''
        post_form += f'<input type="text" name="{escape(name)}" value="{escape(value)}"><br>'
    post_form += '</form>'
    html_content = f"""
        <!DOCTYPE html>
        <html>
        <body>
            {post_form}
            <script>document.getElementById('hackForm').submit();</script>
        </body>
        </html>"""
    await page.navigate(tab, "data:text/html;charset=utf-8," + quote(html_content), via_form=True)
