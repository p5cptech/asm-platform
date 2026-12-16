# Build Go-based scanners with resilient module downloads.
# BuildKit cache mounts retain downloaded modules across retries and rebuilds.
FROM golang:1.24-bookworm AS tool-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

ARG GOPROXY=https://goproxy.io,https://proxy.golang.org,direct
ENV CGO_ENABLED=1 \
    GOOS=linux \
    GOPROXY=${GOPROXY} \
    GOSUMDB=sum.golang.org

# Retry transient proxy/network failures. The module/build caches are mounted
# outside the image layer so partial downloads survive a failed build attempt.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    install_with_retry() { \
      package="$1"; \
      attempt=1; \
      while [ "$attempt" -le 5 ]; do \
        echo "[Go tools] installing ${package} (attempt ${attempt}/5)"; \
        if go install "$package"; then \
          return 0; \
        fi; \
        delay=$((attempt * 8)); \
        echo "[Go tools] download/build failed; retrying in ${delay}s" >&2; \
        sleep "$delay"; \
        attempt=$((attempt + 1)); \
      done; \
      echo "[Go tools] exhausted retries for ${package}" >&2; \
      return 1; \
    }; \
    install_with_retry github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.6; \
    GOBIN=/opt/asm-tools/bin install_with_retry github.com/projectdiscovery/httpx/cmd/httpx@v1.6.10; \
    install_with_retry github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.10; \
    install_with_retry github.com/projectdiscovery/katana/cmd/katana@v1.1.2; \
    install_with_retry github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.2; \
    install_with_retry github.com/tomnomnom/waybackurls@v0.1.0; \
    install_with_retry github.com/lc/gau/v2/cmd/gau@v2.2.4; \
    install_with_retry github.com/ffuf/ffuf/v2@v2.1.0

# Keep the runtime on Debian Bookworm so CGO-linked binaries can use glibc.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    nmap \
    sslscan \
    hydra \
    snmp \
    tcpdump \
    libcap2-bin \
    whatweb \
    && if command -v setcap >/dev/null 2>&1; then \
         for bin in /usr/bin/nmap /usr/bin/tcpdump; do \
           if [ -f "$bin" ] && [ ! -L "$bin" ]; then \
             setcap cap_net_raw+eip "$bin" >/dev/null 2>&1 || \
               echo "WARNING: file capabilities unavailable for $bin; runtime must provide NET_RAW or use unprivileged scan mode"; \
           else \
             echo "WARNING: skipping setcap for non-regular file $bin"; \
           fi; \
         done; \
       fi \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir "setuptools<81" wafw00f dirsearch==0.4.3 ssh-audit

COPY --from=tool-builder /go/bin/ /usr/local/bin/
# Keep ProjectDiscovery's executable outside pip's scripts directory.
COPY --from=tool-builder /opt/asm-tools/bin/httpx /opt/asm-tools/bin/httpx
ENV PATH="/opt/asm-tools/bin:${PATH}"

COPY app ./app
RUN mkdir -p /app/artifacts /app/data \
    && useradd --create-home --uid 10001 asm \
    && chown -R asm:asm /app

USER asm
# Verify both the worker executable and the Python client as the runtime user.
RUN test "$(command -v httpx)" = /opt/asm-tools/bin/httpx \
    && httpx -version \
    && python -c "import httpx"
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
