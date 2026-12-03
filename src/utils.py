import asyncio
import json
import logging
import os
import platform
import re
import shutil
import sys
import tempfile
import threading
import urllib.parse

import nodriver

FLARESOLVERR_VERSION = None
PLATFORM_VERSION = None
CHROME_EXE_PATH = None
USER_AGENT = None
XVFB_DISPLAY = None

# Persistent async event loop running in a background thread
_loop = None
_loop_thread = None


def _ensure_event_loop():
    global _loop, _loop_thread
    if _loop is None:
        _loop = asyncio.new_event_loop()
        _loop_thread = threading.Thread(target=_loop.run_forever, daemon=True)
        _loop_thread.start()


def run_async(coro, timeout=None):
    _ensure_event_loop()
    if timeout:
        coro = asyncio.wait_for(coro, timeout)
    future = asyncio.run_coroutine_threadsafe(coro, _loop)
    return future.result()


def get_config_log_html() -> bool:
    return os.environ.get('LOG_HTML', 'false').lower() == 'true'


def get_config_headless() -> bool:
    return os.environ.get('HEADLESS', 'true').lower() == 'true'


def get_config_disable_media() -> bool:
    return os.environ.get('DISABLE_MEDIA', 'false').lower() == 'true'


CHROME_VERSION = None
NODRIVER_VERSION = None


def get_chrome_version() -> str:
    """Return the version string of the Chrome/Chromium that will be launched (cached)."""
    global CHROME_VERSION
    if CHROME_VERSION is not None:
        return CHROME_VERSION
    import subprocess
    try:
        exe = get_chrome_exe_path()
        out = subprocess.check_output([exe, '--version'], stderr=subprocess.STDOUT, timeout=10)
        CHROME_VERSION = out.decode(errors='replace').strip()
    except Exception:
        CHROME_VERSION = 'unknown'
    return CHROME_VERSION


def get_nodriver_version() -> str:
    """Return the installed nodriver package version (cached)."""
    global NODRIVER_VERSION
    if NODRIVER_VERSION is not None:
        return NODRIVER_VERSION
    try:
        import importlib.metadata
        NODRIVER_VERSION = importlib.metadata.version('nodriver')
    except Exception:
        NODRIVER_VERSION = 'unknown'
    return NODRIVER_VERSION


def get_flaresolverr_version() -> str:
    global FLARESOLVERR_VERSION
    if FLARESOLVERR_VERSION is not None:
        return FLARESOLVERR_VERSION

    package_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, 'package.json')
    if not os.path.isfile(package_path):
        package_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'package.json')
    with open(package_path) as f:
        FLARESOLVERR_VERSION = json.loads(f.read())['version']
        return FLARESOLVERR_VERSION

def get_current_platform() -> str:
    global PLATFORM_VERSION
    if PLATFORM_VERSION is not None:
        return PLATFORM_VERSION
    PLATFORM_VERSION = os.name
    return PLATFORM_VERSION


def create_proxy_extension(proxy: dict) -> str:
    parsed_url = urllib.parse.urlparse(proxy['url'])
    scheme = parsed_url.scheme
    host = parsed_url.hostname
    port = parsed_url.port
    username = proxy['username']
    password = proxy['password']
    manifest_json = """
    {
        "version": "1.0.0",
        "manifest_version": 3,
        "name": "Chrome Proxy",
        "permissions": [
            "proxy",
            "tabs",
            "storage",
            "webRequest",
            "webRequestAuthProvider"
        ],
        "host_permissions": [
          "<all_urls>"
        ],
        "background": {
          "service_worker": "background.js"
        },
        "minimum_chrome_version": "76.0.0"
    }
    """

    background_js = """
    var config = {
        mode: "fixed_servers",
        rules: {
            singleProxy: {
                scheme: "%s",
                host: "%s",
                port: %d
            },
            bypassList: ["localhost"]
        }
    };

    chrome.proxy.settings.set({value: config, scope: "regular"}, function() {});

    function callbackFn(details) {
        return {
            authCredentials: {
                username: "%s",
                password: "%s"
            }
        };
    }

    chrome.webRequest.onAuthRequired.addListener(
        callbackFn,
        { urls: ["<all_urls>"] },
        ['blocking']
    );
    """ % (
        scheme,
        host,
        port,
        username,
        password
    )

    proxy_extension_dir = tempfile.mkdtemp()

    with open(os.path.join(proxy_extension_dir, "manifest.json"), "w") as f:
        f.write(manifest_json)

    with open(os.path.join(proxy_extension_dir, "background.js"), "w") as f:
        f.write(background_js)

    return proxy_extension_dir


async def get_browser(proxy: dict = None):
    """Launch a nodriver browser and return (browser, tab)."""
    logging.debug('Launching web browser...')

    browser_args = [
        '--no-sandbox',
        '--window-size=1920,1080',
        '--disable-search-engine-choice-screen',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--no-zygote',
        '--ignore-certificate-errors',
        '--ignore-ssl-errors',
    ]

    IS_ARMARCH = platform.machine().startswith(('arm', 'aarch'))
    if IS_ARMARCH:
        browser_args.append('--disable-gpu-sandbox')

    language = os.environ.get('LANG', None)
    if language is not None:
        browser_args.append('--accept-lang=%s' % language)

    if USER_AGENT is not None:
        browser_args.append('--user-agent=%s' % USER_AGENT)

    proxy_extension_dir = None
    if proxy and all(key in proxy for key in ['url', 'username', 'password']):
        proxy_extension_dir = create_proxy_extension(proxy)
        browser_args.append("--disable-features=DisableLoadExtensionCommandLineSwitch")
        browser_args.append("--load-extension=%s" % os.path.abspath(proxy_extension_dir))
    elif proxy and 'url' in proxy:
        proxy_url = proxy['url']
        logging.debug("Using proxy: %s", proxy_url)
        browser_args.append('--proxy-server=%s' % proxy_url)

    # Headless handling
    use_headless = False
    if get_config_headless():
        if os.name == 'nt':
            use_headless = True
        else:
            start_xvfb_display()

    browser_executable_path = get_chrome_exe_path()

    try:
        browser = await nodriver.start(
            browser_executable_path=browser_executable_path,
            browser_args=browser_args,
            headless=use_headless,
        )
    except Exception as e:
        logging.error("Error starting Chrome: %s" % e)
        raise e

    # Clean up proxy extension directory
    if proxy_extension_dir is not None:
        shutil.rmtree(proxy_extension_dir, ignore_errors=True)

    tab = browser.main_tab
    return browser, tab


async def close_browser(browser):
    """Gracefully close a nodriver browser."""
    try:
        browser.stop()
    except Exception:
        pass


def get_chrome_exe_path() -> str:
    global CHROME_EXE_PATH
    if CHROME_EXE_PATH is not None:
        return CHROME_EXE_PATH
    # linux pyinstaller bundle
    chrome_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'chrome', "chrome")
    if os.path.exists(chrome_path):
        if not os.access(chrome_path, os.X_OK):
            raise Exception(f'Chrome binary "{chrome_path}" is not executable. '
                            f'Please, extract the archive with "tar xzf <file.tar.gz>".')
        CHROME_EXE_PATH = chrome_path
        return CHROME_EXE_PATH
    # windows pyinstaller bundle
    chrome_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'chrome', "chrome.exe")
    if os.path.exists(chrome_path):
        CHROME_EXE_PATH = chrome_path
        return CHROME_EXE_PATH
    # system - use nodriver's built-in detection
    from nodriver import start
    # nodriver auto-detects Chrome; try common locations
    if os.name == 'nt':
        for path in [
            os.path.expandvars(r'%PROGRAMFILES%\Google\Chrome\Application\chrome.exe'),
            os.path.expandvars(r'%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe'),
            os.path.expandvars(r'%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe'),
        ]:
            if os.path.exists(path):
                CHROME_EXE_PATH = path
                return CHROME_EXE_PATH
    else:
        for path in ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome',
                      '/usr/bin/google-chrome-stable']:
            if os.path.exists(path):
                CHROME_EXE_PATH = path
                return CHROME_EXE_PATH
    # Let nodriver figure it out - return None so nodriver uses its default
    CHROME_EXE_PATH = None
    return CHROME_EXE_PATH


def get_user_agent() -> str:
    global USER_AGENT
    if USER_AGENT is not None:
        return USER_AGENT

    try:
        browser, tab = run_async(get_browser())
        USER_AGENT = run_async(tab.evaluate("navigator.userAgent"))
        USER_AGENT = re.sub('HEADLESS', '', USER_AGENT, flags=re.IGNORECASE)
        return USER_AGENT
    except Exception as e:
        raise Exception("Error getting browser User-Agent. " + str(e))
    finally:
        if browser is not None:
            run_async(close_browser(browser))


def start_xvfb_display():
    global XVFB_DISPLAY
    if XVFB_DISPLAY is None:
        from xvfbwrapper import Xvfb
        XVFB_DISPLAY = Xvfb()
        XVFB_DISPLAY.start()


def object_to_dict(_object):
    json_dict = json.loads(json.dumps(_object, default=lambda o: o.__dict__))
    # remove hidden fields
    return {k: v for k, v in json_dict.items() if not k.startswith('__')}
