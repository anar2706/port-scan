# Port-scan service image — naabu behind a FastAPI endpoint. Deploy on a dedicated
# server so port-scan traffic (and provider blocks) stay off the main scanner box.
FROM python:3.12-slim

# naabu links libpcap at runtime for SYN scans. SYN scans also need raw-socket
# privileges — the container runs with cap_add NET_RAW (see docker-compose.yml).
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery naabu — fetch the static glibc GitHub release (the Alpine/musl
# image binary won't run on this glibc slim image). Arch-aware.
ARG NAABU_VERSION=2.6.1
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
        amd64) a=amd64 ;; \
        arm64|aarch64) a=arm64 ;; \
        *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/naabu.zip \
        "https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu_${NAABU_VERSION}_linux_${a}.zip"; \
    unzip -o /tmp/naabu.zip naabu -d /tmp; \
    mv /tmp/naabu /usr/local/bin/naabu; \
    chmod +x /usr/local/bin/naabu; \
    rm -f /tmp/naabu.zip; \
    naabu -version   # fail the build now if the binary can't actually run

# ffuf for path fuzzing (POST /ffuf). Release tarball, arch-aware like naabu.
ARG FFUF_VERSION=2.1.0
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
        amd64) a=amd64 ;; \
        arm64|aarch64) a=arm64 ;; \
        *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/ffuf.tgz \
        "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${a}.tar.gz"; \
    tar -xzf /tmp/ffuf.tgz -C /usr/local/bin ffuf; \
    rm -f /tmp/ffuf.tgz; \
    ffuf -V

RUN pip install --no-cache-dir "fastapi>=0.104.0" "uvicorn[standard]>=0.24.0"

WORKDIR /app
COPY wordlists/*.txt wordlists/
COPY main.py .

EXPOSE 6600
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "6600"]
