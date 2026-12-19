FROM python:3.13-slim-bookworm AS builder

# Build dummy packages to skip installing them and their dependencies
RUN apt-get update \
    && apt-get install -y --no-install-recommends equivs \
    && equivs-control libgl1-mesa-dri \
    && printf 'Section: misc\nPriority: optional\nStandards-Version: 3.9.2\nPackage: libgl1-mesa-dri\nVersion: 99.0.0\nDescription: Dummy package for libgl1-mesa-dri\n' >> libgl1-mesa-dri \
    && equivs-build libgl1-mesa-dri \
    && mv libgl1-mesa-dri_*.deb /libgl1-mesa-dri.deb \
    && equivs-control adwaita-icon-theme \
    && printf 'Section: misc\nPriority: optional\nStandards-Version: 3.9.2\nPackage: adwaita-icon-theme\nVersion: 99.0.0\nDescription: Dummy package for adwaita-icon-theme\n' >> adwaita-icon-theme \
    && equivs-build adwaita-icon-theme \
    && mv adwaita-icon-theme_*.deb /adwaita-icon-theme.deb

FROM python:3.13-slim-bookworm

# Copy dummy packages
COPY --from=builder /*.deb /

# Install dependencies and create flaresolverr user
# You can test Chromium running this command inside the container:
#    xvfb-run -s "-screen 0 1600x1200x24" chromium --no-sandbox
WORKDIR /app

# TARGETARCH is provided automatically by Docker buildx (amd64 / arm64).
ARG TARGETARCH

    # Install dummy packages
RUN dpkg -i /libgl1-mesa-dri.deb \
    && dpkg -i /adwaita-icon-theme.deb \
    # Install dependencies (no chromium-driver needed, nodriver uses CDP directly)
    && apt-get update \
    && apt-get install -y --no-install-recommends xvfb dumb-init \
        procps curl vim xauth gnupg ca-certificates \
    # Browser: real Google Chrome on amd64 for the freshest fingerprint;
    # Debian chromium on arm64 (Google ships no official arm64 Chrome).
    && if [ "$TARGETARCH" = "amd64" ]; then \
         curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /usr/share/keyrings/google-chrome.gpg \
         && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list \
         && apt-get update \
         # libdbus-glib-1-2 is the one Firefox runtime lib Chrome doesn't pull in,
         # needed by the optional Camoufox fallback engine (amd64 only).
         && apt-get install -y --no-install-recommends google-chrome-stable libdbus-glib-1-2; \
       else \
         apt-get install -y --no-install-recommends chromium chromium-common; \
       fi \
    # Remove temporary files and hardware decoding libraries
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /usr/lib/x86_64-linux-gnu/libmfxhw* \
    && rm -f /usr/lib/x86_64-linux-gnu/mfx/* \
    # Create flaresolverr user
    && useradd --home-dir /app --shell /bin/sh flaresolverr \
    && chown -R flaresolverr:flaresolverr . \
    # Create config dir
    && mkdir /config \
    && chown flaresolverr:flaresolverr /config

VOLUME /config

# Install Python dependencies
COPY requirements.txt .
RUN pip install -r requirements.txt \
    # Optional fallback engine (amd64 only): Camoufox = stealth Firefox via Playwright,
    # used only when CAMOUFOX_FALLBACK=true. Harmless to ship; unused when disabled.
    && if [ "$TARGETARCH" = "amd64" ]; then pip install "camoufox[geoip]" playwright-captcha; fi \
    # Remove temporary files
    && rm -rf /root/.cache

# Pre-fetch Camoufox's Firefox + the fpgen fingerprint model as ROOT (amd64 only),
# so the model installs into the root-owned site-packages and the runtime user can
# read it (a fetch run as the non-root user can't write there). The browser cache
# goes to a shared dir XDG_CACHE_HOME points at, which both this fetch and the
# runtime user then share; it's handed to flaresolverr so the browser is readable.
ENV XDG_CACHE_HOME=/opt/cache
RUN if [ "$TARGETARCH" = "amd64" ]; then \
      mkdir -p /opt/cache \
      # Full Firefox runtime deps (incl. libavcodec for H.264/WebCodecs) so Camoufox
      # reads as a stock Firefox rather than a crippled/hardened one.
      && (python -m playwright install-deps firefox || (apt-get update && apt-get install -y --no-install-recommends libavcodec60)) \
      && python -m camoufox fetch \
      && (python -m fpgen fetch || true) \
      # The fpgen fingerprint model lands in root-owned site-packages. Hand both it
      # and the browser cache to the runtime user so Camoufox can read (and decompress)
      # the model at launch instead of trying — and failing — to re-download it.
      && chmod -R a+rX /usr/local/lib/python3.13/site-packages/fpgen/data \
      # playwright_captcha writes a generated init script into its own package dir at
      # runtime, so the runtime user needs to own it too.
      && chown -R flaresolverr:flaresolverr \
           /usr/local/lib/python3.13/site-packages/fpgen/data \
           /usr/local/lib/python3.13/site-packages/playwright_captcha \
           /opt/cache; \
    fi

USER flaresolverr

COPY src .
COPY package.json ../

EXPOSE 8191
EXPOSE 8192

# Container healthcheck — the /health endpoint is cheap and trace-free.
# start-period gives the browser time to launch on first boot.
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -fsS "http://localhost:${PORT:-8191}/health" || exit 1

# dumb-init avoids zombie chromium processes
ENTRYPOINT ["/usr/bin/dumb-init", "--"]

CMD ["/usr/local/bin/python", "-u", "/app/flaresolverr.py"]
