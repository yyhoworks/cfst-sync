FROM python:3.12-alpine

ARG TARGETARCH=amd64
ARG CFST_VERSION=v2.3.5

RUN set -eux; \
    apk add --no-cache ca-certificates curl tar tzdata; \
    case "${TARGETARCH}" in \
      amd64|arm64) arch="${TARGETARCH}" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /opt /data; \
    curl -fsSL "https://github.com/XIU2/CloudflareSpeedTest/releases/download/${CFST_VERSION}/cfst_linux_${arch}.tar.gz" \
      -o /tmp/cfst.tar.gz; \
    tar -xzf /tmp/cfst.tar.gz -C /opt; \
    rm -f /tmp/cfst.tar.gz; \
    if [ -f /opt/cfst ] && [ ! -f /opt/CloudflareST ]; then ln -s /opt/cfst /opt/CloudflareST; fi; \
    chmod +x /opt/CloudflareST; \
    test -f /opt/ip.txt; \
    test -f /opt/ipv6.txt

WORKDIR /opt/cfst-sync
COPY app /opt/cfst-sync/app

ENV DATA_DIR=/data \
    UI_HOST=0.0.0.0 \
    UI_PORT=8765 \
    PYTHONUNBUFFERED=1

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request, os; h=os.getenv('UI_HOST','0.0.0.0'); h='127.0.0.1' if h in ('0.0.0.0','::','') else h; urllib.request.urlopen(f'http://{h}:{os.getenv(\"UI_PORT\",\"8765\")}/api/health', timeout=3)" || exit 1

ENTRYPOINT ["python3", "-m", "app.main"]
