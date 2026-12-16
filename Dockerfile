# Build scanner binaries on Debian (glibc) with CGO enabled.
# Naabu's gopacket/pcap dependency requires CGO and libpcap headers.
FROM golang:1.24-bookworm AS tool-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    build-essential \
    pkg-config \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

ENV CGO_ENABLED=1

RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.6 \
 && GOBIN=/opt/asm-tools/bin go install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.10 \
 && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.4 \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.10 \
 && go install github.com/projectdiscovery/katana/cmd/katana@v1.1.2 \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.2 \
 && go install github.com/tomnomnom/waybackurls@v0.1.0 \
 && go install github.com/lc/gau/v2/cmd/gau@v2.2.4

# Keep the runtime on the same Debian family as the builder so CGO-linked
# binaries (notably Naabu) can load glibc and libpcap correctly.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    nmap \
    whatweb \
    libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir wafw00f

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
