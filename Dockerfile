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
    && if [ "$TARGETARCH" = "amd64" ]; then pip install "camoufox[geoip]"; fi \
    # Remove temporary files
    && rm -rf /root/.cache

USER flaresolverr

COPY src .
COPY package.json ../

# Pre-fetch Camoufox's Firefox (amd64 only) as the runtime user so the fallback is
# ready on first request. Non-fatal: if the download fails, the fallback just stays
# unavailable and Chrome keeps working as normal.
RUN if [ "$TARGETARCH" = "amd64" ]; then \
      python -m camoufox fetch || echo "camoufox fetch failed; fallback will be unavailable"; \
    fi

EXPOSE 8191
EXPOSE 8192

# Container healthcheck — the /health endpoint is cheap and trace-free.
# start-period gives the browser time to launch on first boot.
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -fsS "http://localhost:${PORT:-8191}/health" || exit 1

# dumb-init avoids zombie chromium processes
ENTRYPOINT ["/usr/bin/dumb-init", "--"]

CMD ["/usr/local/bin/python", "-u", "/app/flaresolverr.py"]
