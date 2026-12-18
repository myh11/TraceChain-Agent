FROM ghcr.io/usestrix/strix-sandbox:1.3.0

USER root

ARG CODEX_VERSION=0.166.0

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       bpftool clang libbpf-dev libelf-dev make pkg-config strace time zlib1g-dev \
    && npm install --global "@openai/codex@${CODEX_VERSION}" \
    && ln -sf /home/pentester/.npm-global/bin/codex /usr/local/bin/codex \
    && codex --version \
    && strace --version | head -n 1 \
    && rm -rf /var/lib/apt/lists/* /root/.npm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CODEX_HOME=/tmp/tracechain-codex-home \
    HOME=/tmp/tracechain-home

WORKDIR /workspace
ENTRYPOINT ["/bin/sh"]
