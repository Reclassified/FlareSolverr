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

# Cookie cache
cookie_cache = {}  # { domain: { cookies, timestamp, user_agent } }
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

# Optional second engine. When a Chrome/nodriver solve fails and CAMOUFOX_FALLBACK
# is on, retry the request once with Camoufox (a stealth Firefox) driven by
# Playwright. Firefox presents a different fingerprint, so it clears some Cloudflare
# configs Chromium can't. Off by default; it roughly doubles the time on a miss, and
# it won't help an IP-reputation block (same egress IP). amd64 only — Camoufox ships
# an amd64 Firefox; on arm64 leave it off. GET requests only for now.
CAMOUFOX_FALLBACK = os.environ.get('CAMOUFOX_FALLBACK', 'false').lower() in ('true', '1', 'yes')
try:
    from camoufox.async_api import AsyncCamoufox as _AsyncCamoufox
    _CAMOUFOX_IMPORTABLE = True
except Exception:
    _AsyncCamoufox = None
    _CAMOUFOX_IMPORTABLE = False


def _camoufox_available() -> bool:
    return _CAMOUFOX_IMPORTABLE

# Domains routed straight to Camoufox, skipping Chrome entirely (comma-separated
# host substrings). Use for sites you've found Chrome can't do but Camoufox can, so
# you don't pay a doomed Chrome attempt first. Also the way to test the engine on a
# solvable challenge. Independent of CAMOUFOX_FALLBACK.
CAMOUFOX_DOMAINS = [d.strip().lower() for d in os.environ.get('CAMOUFOX_DOMAINS', '').split(',') if d.strip()]


def _use_camoufox_directly(req: V1RequestBase) -> bool:
    if not (CAMOUFOX_DOMAINS and _camoufox_available()):
        return False
    try:
        host = urlparse(req.url).netloc.lower()
    except Exception:
        return False
    return any(d in host for d in CAMOUFOX_DOMAINS)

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
    'camoufox_attempts': 0,  # times the Camoufox fallback was tried
    'camoufox_solved': 0,    # times the Camoufox fallback succeeded
}

# Human-readable labels for the failure reason tags emitted by the solve loop.
FAILURE_REASON_LABELS = {
    'ip_banned': 'IP banned / blocked by Cloudflare',
    'captcha_required': 'Interactive Turnstile, no solver configured',
    'turnstile_unsolved': 'Turnstile not solved in time',
    'ddos_guard': 'DDoS-Guard not cleared',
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
        'camoufox_fallback': CAMOUFOX_FALLBACK and _camoufox_available(),
        'camoufox_attempts': _metrics['camoufox_attempts'],
        'camoufox_solved': _metrics['camoufox_solved'],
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


def _get_cached_cookies(url):
    domain = urlparse(url).netloc
    entry = cookie_cache.get(domain)
    if entry and time.time() - entry['timestamp'] < CACHE_TTL:
        return entry
    return None


def _cache_cookies(url, cookies, user_agent):
    domain = urlparse(url).netloc
    cookie_cache[domain] = {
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
    cached = _get_cached_cookies(req.url)
    if cached and not req.session:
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
        _cache_cookies(req.url, challenge_res.result.cookies, challenge_res.result.userAgent)

    return res


def _cmd_request_post(req: V1RequestBase) -> V1ResponseBase:
    # do some validations
    if req.postData is None:
        raise Exception("Request parameter 'postData' is mandatory in 'request.post' command.")
    if req.returnRawHtml is not None:
        logging.warning("Request parameter 'returnRawHtml' was removed in FlareSolverr v2.")
    if req.download is not None:
        logging.warning("Request parameter 'download' was removed in FlareSolverr v2.")

    # Check cookie cache
    cached = _get_cached_cookies(req.url)
    if cached and not req.session:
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

    challenge_res = _resolve_challenge(req, 'POST')
    res = V1ResponseBase({})
    res.status = challenge_res.status
    res.message = challenge_res.message
    res.solution = challenge_res.result

    # Cache cookies on success
    if challenge_res.status == STATUS_OK and challenge_res.result:
        _cache_cookies(req.url, challenge_res.result.cookies, challenge_res.result.userAgent)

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

    # Concurrency cap: one slot covers the whole solve (Chrome + any Camoufox
    # fallback). Excess requests queue up to their own budget for a free slot;
    # this keeps a burst from launching N browsers at once and starving them all.
    if _solve_semaphore is not None:
        if not _solve_semaphore.acquire(timeout=max(1.0, timeout)):
            raise Exception(
                '[busy] Solver at capacity (MAX_CONCURRENT_SOLVES=%d); no free slot '
                'within the request budget. Raise the cap or add CPU if this recurs.'
                % MAX_CONCURRENT_SOLVES)
    with _concurrency_lock:
        _metrics['active_solves'] += 1
        if _metrics['active_solves'] > _metrics['peak_concurrent']:
            _metrics['peak_concurrent'] = _metrics['active_solves']

    try:
        # Domains pinned to Camoufox skip Chrome entirely (no fallback to Chrome).
        if method == 'GET' and not req.session and _use_camoufox_directly(req):
            logging.info("Routing %s straight to Camoufox (CAMOUFOX_DOMAINS)", req.url)
            _metrics['camoufox_attempts'] += 1
            res = _solve_with_camoufox(req, method)
            _metrics['camoufox_solved'] += 1
            return res
        try:
            return _solve_with_chrome(req, method)
        except Exception as chrome_err:
            # Auto-fallback: retry once with Camoufox (stealth Firefox). Its different
            # fingerprint clears some Cloudflare configs Chromium can't. Only for a
            # non-session GET, when enabled and importable. Doubles time on a miss and
            # won't help an IP-reputation block, but costs nothing on the common path.
            if (CAMOUFOX_FALLBACK and not req.session and method == 'GET'
                    and _camoufox_available()):
                logging.warning("Chrome solve failed (%s) — retrying with Camoufox",
                                str(chrome_err).replace('\n', ' ')[:160])
                _metrics['camoufox_attempts'] += 1
                res = _solve_with_camoufox(req, method)
                _metrics['camoufox_solved'] += 1
                return res
            raise
    finally:
        with _concurrency_lock:
            _metrics['active_solves'] -= 1
        if _solve_semaphore is not None:
            _solve_semaphore.release()


def _solve_with_chrome(req: V1RequestBase, method: str) -> ChallengeResolutionT:
    """Primary solve path: real Google Chrome driven by nodriver over CDP."""
    timeout = int(req.maxTimeout) / 1000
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
        return utils.run_async(_evil_logic_async(req, browser, tab, method), timeout=timeout)
    except (asyncio.TimeoutError, TimeoutError):
        raise Exception(f'Error solving the challenge. Timeout after {timeout} seconds.')
    except Exception as e:
        raise Exception('Error solving the challenge. ' + str(e).replace('\n', '\\n'))
    finally:
        if not req.session and browser is not None:
            utils.run_async(utils.close_browser(browser))
            logging.debug('A used browser instance has been destroyed')


def _camoufox_proxy(req: V1RequestBase):
    """Build a Playwright proxy dict from the per-request proxy or the PROXY_* env."""
    url = user = pwd = None
    p = getattr(req, 'proxy', None)
    if isinstance(p, dict) and p.get('url'):
        url, user, pwd = p.get('url'), p.get('username'), p.get('password')
    if not url:
        url = os.environ.get('PROXY_URL')
        user = os.environ.get('PROXY_USERNAME')
        pwd = os.environ.get('PROXY_PASSWORD')
    if not url:
        return None
    proxy = {'server': url}
    if user:
        proxy['username'] = user
    if pwd:
        proxy['password'] = pwd
    return proxy


def _solve_with_camoufox(req: V1RequestBase, method: str) -> ChallengeResolutionT:
    """Fallback solve path: Camoufox (stealth Firefox) driven by Playwright."""
    timeout = int(req.maxTimeout) / 1000
    try:
        return utils.run_async(_camoufox_logic_async(req, method), timeout=timeout)
    except (asyncio.TimeoutError, TimeoutError):
        raise Exception(f'Error solving the challenge (Camoufox). Timeout after {timeout} seconds.')
    except Exception as e:
        raise Exception('Error solving the challenge (Camoufox). ' + str(e).replace('\n', '\\n'))


# --- Turnstile interaction for the Camoufox path -----------------------------
# A Cloudflare interstitial won't clear passively; its checkbox has to be clicked.
# We locate the widget via DOM locators (never page scripts, which reset the
# challenge) and click through the container, leaving the closed shadow root alone.
_CF_TURNSTILE_INPUT = 'input[name="cf-turnstile-response"]'
_CF_WIDGET_DEPTHS = (1, 2, 3, 4)
_CF_CHECKBOX_INSET = 25
_CF_CLICK_COOLDOWN = 4.0      # seconds to wait after a successful click
_CF_PROBE_INTERVAL = 0.5      # seconds between click attempts when none landed yet
_CF_POLL_INTERVAL = 0.5       # seconds between "is it gone?" checks


async def _cf_widget_box(page):
    """Bounding box of the Turnstile widget container, or None."""
    for depth in _CF_WIDGET_DEPTHS:
        widget = page.locator(f"{_CF_TURNSTILE_INPUT} >> xpath=ancestor::div[{depth}]")
        try:
            if await widget.count() == 0:
                continue
            box = await widget.first.bounding_box(timeout=1000)
            if box and box["width"] > 40 and 20 < box["height"] < 120:
                return box
        except Exception:
            continue
    return None


async def _cf_checkbox_answered(page) -> bool:
    """True once Turnstile has filled in its response token."""
    try:
        token = page.locator(_CF_TURNSTILE_INPUT)
        if await token.count() > 0:
            return bool(await token.first.input_value(timeout=1000))
    except Exception:
        pass
    return False


async def _cf_click_checkbox(page) -> bool:
    """Humanized click through the widget container. Returns True if a box was found."""
    box = await _cf_widget_box(page)
    if not box:
        return False
    await page.mouse.move(box["x"] + _CF_CHECKBOX_INSET, box["y"] + box["height"] / 2)
    await page.mouse.down()
    await page.mouse.up()
    return True


async def _cf_challenge_gone(page) -> bool:
    """True when the interstitial markup is really gone (title back + selectors absent),
    double-checked across a short interval so we don't catch a mid-navigation blip."""
    title = await page.title()
    if any(title and t.lower() == title.lower() for t in CHALLENGE_TITLES):
        return False
    for selector in CHALLENGE_SELECTORS:
        try:
            if await page.query_selector(selector):
                return False
        except Exception:
            continue
    await asyncio.sleep(_CF_POLL_INTERVAL)
    for selector in CHALLENGE_SELECTORS:
        try:
            if await page.query_selector(selector):
                return False
        except Exception:
            continue
    return True


async def _camoufox_logic_async(req: V1RequestBase, method: str) -> ChallengeResolutionT:
    """Playwright/Camoufox port of the solve loop. Mirrors _evil_logic_async but
    uses Playwright's page API instead of CDP. GET only for now."""
    if method != 'GET':
        raise Exception('Camoufox fallback currently supports GET requests only')

    request_start = time.time()
    res = ChallengeResolutionT({})
    res.status = STATUS_OK
    res.message = ""

    # humanize = realistic mouse motion (needed for the checkbox click to be accepted);
    # geoip = align locale/timezone/geolocation to the egress (or proxy) IP so the
    # fingerprint is internally consistent instead of reading as a hardened browser.
    launch_kwargs = {'headless': True, 'humanize': True, 'geoip': True}
    proxy = _camoufox_proxy(req)
    if proxy:
        launch_kwargs['proxy'] = proxy

    async with _AsyncCamoufox(**launch_kwargs) as browser:
        page = await browser.new_page()
        await page.goto(req.url, wait_until='domcontentloaded', timeout=int(req.maxTimeout))

        page_title = await page.title()

        # Access denied (IP ban) detection
        for title in ACCESS_DENIED_TITLES:
            if page_title and page_title.startswith(title):
                raise Exception('[ip_banned] Cloudflare has blocked this request (Camoufox). '
                                'Probably your IP is banned for this site.')

        # Challenge detection by title, then by selector
        challenge_found = any(page_title and t.lower() == page_title.lower()
                              for t in CHALLENGE_TITLES)
        if not challenge_found:
            for selector in CHALLENGE_SELECTORS:
                try:
                    if await page.query_selector(selector):
                        challenge_found = True
                        break
                except Exception:
                    continue

        if challenge_found:
            logging.info("Challenge detected (Camoufox). Title: %s", page_title)
            # A Turnstile interstitial does not clear on its own — it has to be
            # clicked. Poll for it to go, and whenever the widget is up and its token
            # isn't filled yet, humanized-click its checkbox (on a cooldown).
            deadline = request_start + (int(req.maxTimeout) / 1000) - CHALLENGE_SOLVE_MARGIN
            clicks = 0
            next_click = 0.0
            while True:
                if await _cf_challenge_gone(page):
                    break
                if time.time() >= deadline:
                    raise Exception('[js_timeout] Camoufox: challenge did not clear '
                                    'within the time budget.')
                if time.time() >= next_click:
                    clicked = False
                    try:
                        if not await _cf_checkbox_answered(page):
                            clicked = await _cf_click_checkbox(page)
                    except Exception:
                        clicked = False
                    if clicked:
                        clicks += 1
                        logging.info("Clicked the challenge checkbox (Camoufox, attempt %d)", clicks)
                    next_click = time.time() + (_CF_CLICK_COOLDOWN if clicked else _CF_PROBE_INTERVAL)
                await asyncio.sleep(_CF_POLL_INTERVAL)

            if SOLVE_WAIT > 0:
                await asyncio.sleep(SOLVE_WAIT)
            logging.info("Challenge solved! (Camoufox, %d click(s))", clicks)
            res.message = "Challenge solved!"
        else:
            logging.info("Challenge not detected! (Camoufox)")
            res.message = "Challenge not detected!"

        challenge_res = ChallengeResolutionResultT({})
        challenge_res.url = page.url
        challenge_res.status = 200

        try:
            pw_cookies = await page.context.cookies()
            challenge_res.cookies = [
                {
                    'name': c.get('name'),
                    'value': c.get('value'),
                    'domain': c.get('domain', ''),
                    'path': c.get('path', '/'),
                    'expires': c.get('expires', -1),
                    'httpOnly': c.get('httpOnly', False),
                    'secure': c.get('secure', False),
                    'sameSite': c.get('sameSite', 'None'),
                }
                for c in pw_cookies
            ]
        except Exception as e:
            logging.debug("Error getting cookies (Camoufox): %s", str(e))
            challenge_res.cookies = []

        try:
            challenge_res.userAgent = await page.evaluate("() => navigator.userAgent")
        except Exception:
            challenge_res.userAgent = utils.get_user_agent()
        challenge_res.turnstile_token = None

        if not req.returnOnlyCookies:
            challenge_res.headers = {}
            if req.waitInSeconds and req.waitInSeconds > 0:
                await asyncio.sleep(req.waitInSeconds)
            challenge_res.response = await page.content()

        res.result = challenge_res
        return res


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
        await tab.get(req.url)

        turnstile_challenge_found = False
        for selector in TURNSTILE_SELECTORS:
            try:
                el = await tab.query_selector(selector)
                if el:
                    turnstile_challenge_found = True
                    logging.info("Turnstile challenge detected. Selector found: " + selector)
                    break
            except Exception:
                continue

        if turnstile_challenge_found:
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
    for selector in ('iframe[src*="challenges.cloudflare.com"]', '#turnstile-wrapper', '.cf-turnstile'):
        try:
            if await tab.query_selector(selector):
                return CHALLENGE_TYPE_TURNSTILE
        except Exception:
            continue
    return CHALLENGE_TYPE_JS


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
    raise Exception("[js_timeout] Cloudflare JS challenge did not clear within the time budget "
                    "(commonly IP reputation or a browser-fingerprint mismatch, not necessarily a bug).")


async def _evil_logic_async(req: V1RequestBase, browser, tab, method: str) -> ChallengeResolutionT:
    request_start = time.time()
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
            await tab.get(req.url)
        else:
            turnstile_token = await _resolve_turnstile_captcha_async(req, browser, tab)

    # Set cookies if required
    if req.cookies is not None and len(req.cookies) > 0:
        logging.debug('Setting cookies...')
        try:
            cookie_params = [
                CookieParam(
                    name=cookie['name'],
                    value=cookie['value'],
                    domain=cookie.get('domain', ''),
                    path=cookie.get('path', '/'),
                )
                for cookie in req.cookies
            ]
            await tab.send(cdp_storage.set_cookies(cookie_params))
        except Exception as e:
            logging.debug("Failed to set cookies: %s", str(e))
        # Reload the page
        if method == 'POST':
            await _post_request_async(req, tab)
        else:
            await tab.get(req.url)

    # Wait for the page
    page_source = await tab.get_content()
    if utils.get_config_log_html():
        logging.debug(f"Response HTML:\n{page_source}")
    page_title = await tab.evaluate("document.title")

    # Find access denied titles
    for title in ACCESS_DENIED_TITLES:
        if page_title and page_title.startswith(title):
            raise Exception('[ip_banned] Cloudflare has blocked this request. '
                            'Probably your IP is banned for this site, check in your web browser.')
    # Find access denied selectors
    for selector in ACCESS_DENIED_SELECTORS:
        try:
            el = await tab.query_selector(selector)
            if el:
                raise Exception('Cloudflare has blocked this request. '
                                'Probably your IP is banned for this site, check in your web browser.')
        except Exception as e:
            if 'Cloudflare has blocked' in str(e):
                raise
            continue

    # Find challenge by title
    challenge_found = False
    for title in CHALLENGE_TITLES:
        if page_title and title.lower() == page_title.lower():
            challenge_found = True
            logging.info("Challenge detected. Title found: " + page_title)
            break
    if not challenge_found:
        # Find challenge by selectors
        for selector in CHALLENGE_SELECTORS:
            try:
                el = await tab.query_selector(selector)
                if el:
                    challenge_found = True
                    logging.info("Challenge detected. Selector found: " + selector)
                    break
            except Exception:
                continue

    attempt = 0
    if challenge_found:
        solver = _get_captcha_solver()
        has_solver = solver.__class__.__name__ != 'NoOpSolver'
        challenge_type = await _classify_challenge(tab, page_title)
        logging.info("Challenge type: %s", challenge_type)
        # Exit with a classified reason a few seconds before the hard maxTimeout,
        # so failures report *why* instead of an opaque "Timeout after Ns".
        # Anchored to the request start (not the loop start) so it always lands
        # before the outer wait_for(maxTimeout), regardless of navigation time.
        deadline = request_start + (int(req.maxTimeout) / 1000) - CHALLENGE_SOLVE_MARGIN
        while True:
            attempt += 1

            # Timed out without clearing -> raise a specific, tagged reason
            if time.time() >= deadline:
                final_type = await _classify_challenge(tab, await tab.evaluate("document.title"))
                _raise_unsolved(final_type, has_solver)

            logging.debug("Waiting for challenge to be solved (attempt %d, type=%s)...", attempt, challenge_type)

            await asyncio.sleep(SHORT_TIMEOUT)

            # Check if title has changed
            current_title = await tab.evaluate("document.title")
            title_changed = True
            for title in CHALLENGE_TITLES:
                if current_title and title.lower() == current_title.lower():
                    title_changed = False
                    break

            if title_changed:
                # Check if selectors have disappeared
                selectors_gone = True
                for selector in CHALLENGE_SELECTORS:
                    try:
                        el = await tab.query_selector(selector)
                        if el:
                            selectors_gone = False
                            break
                    except Exception:
                        continue

                if selectors_gone:
                    break

            # Click verify if stuck
            await click_verify_async(tab)

            # Check for Turnstile and try API solve
            if attempt % 3 == 0 and has_solver:
                try:
                    sitekey = await tab.evaluate(
                        "document.querySelector('.cf-turnstile')?.getAttribute('data-sitekey') || "
                        "document.querySelector('[data-sitekey]')?.getAttribute('data-sitekey') || ''"
                    )
                    if sitekey:
                        token = await solver.solve_turnstile(sitekey, req.url)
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
    challenge_res.url = await tab.evaluate("window.location.href")
    challenge_res.status = 200

    # Get cookies
    try:
        all_cookies = await browser.cookies.get_all()
        challenge_res.cookies = [
            {
                'name': c.name,
                'value': c.value,
                'domain': c.domain,
                'path': c.path,
                'expires': c.expires if c.expires else -1,
                'httpOnly': c.http_only,
                'secure': c.secure,
                'sameSite': c.same_site.value if c.same_site else 'None',
            }
            for c in all_cookies
        ]
    except Exception as e:
        logging.debug("Error getting cookies: %s", str(e))
        challenge_res.cookies = []

    challenge_res.userAgent = utils.get_user_agent()
    challenge_res.turnstile_token = turnstile_token

    if not req.returnOnlyCookies:
        challenge_res.headers = {}

        if req.waitInSeconds and req.waitInSeconds > 0:
            logging.info("Waiting " + str(req.waitInSeconds) + " seconds before returning the response...")
            await asyncio.sleep(req.waitInSeconds)

        challenge_res.response = await tab.get_content()

    if req.returnScreenshot:
        try:
            challenge_res.screenshot = await tab.send(cdp_page.capture_screenshot())
        except Exception as e:
            logging.debug("Error taking screenshot: %s", str(e))
            challenge_res.screenshot = None

    res.result = challenge_res
    return res


async def _post_request_async(req: V1RequestBase, tab):
    post_form = f'<form id="hackForm" action="{req.url}" method="POST">'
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
        value = value.replace('"', '&quot;')
        post_form += f'<input type="text" name="{escape(quote(name))}" value="{escape(quote(value))}"><br>'
    post_form += '</form>'
    html_content = f"""
        <!DOCTYPE html>
        <html>
        <body>
            {post_form}
            <script>document.getElementById('hackForm').submit();</script>
        </body>
        </html>"""
    await tab.get("data:text/html;charset=utf-8,{html_content}".format(html_content=html_content))
