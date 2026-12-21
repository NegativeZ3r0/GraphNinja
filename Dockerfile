# syntax=docker/dockerfile:1.7
FROM eclipse-temurin:21-jdk-jammy

ARG TARGETARCH
ARG JOERN_VERSION=v4.0.714
ARG DEBIAN_FRONTEND=noninteractive

# Install system dependencies required by Joern, Git, and uv
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    git \
    jq \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Install pinned uv from the official Astral image
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /uvx /usr/local/bin/

# Install pinned Joern CLI + server into /opt/joern
WORKDIR /opt/joern
RUN case "${TARGETARCH:-amd64}" in \
        amd64) JOERN_ARCH="x86_64" ;; \
        arm64) JOERN_ARCH="arm64" ;; \
        *) JOERN_ARCH="x86_64" ;; \
    esac \
    && if [ "$JOERN_VERSION" = "latest" ]; then \
        BASE_URL="https://github.com/joernio/joern/releases/latest/download"; \
    else \
        BASE_URL="https://github.com/joernio/joern/releases/download/${JOERN_VERSION}"; \
    fi \
    && (curl -fsSL "${BASE_URL}/joern-cli-linux-${JOERN_ARCH}.zip" -o joern-cli.zip \
        || curl -fsSL "${BASE_URL}/joern-cli.zip" -o joern-cli.zip) \
    && unzip -q joern-cli.zip \
    && rm -f joern-cli.zip \
    && chmod +x /opt/joern/joern-cli/joern* \
    && (chmod +x /opt/joern/joern-cli/c2cpg.sh || true)

ENV PATH="/opt/joern/joern-cli:${PATH}"
ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy
ENV UV_PYTHON_INSTALL_DIR=/opt/python

# Install Python 3.14 via uv
RUN uv python install 3.14

# Copy lockfile and install GraphNinja reproducibly
WORKDIR /opt/graphninja
COPY pyproject.toml uv.lock .python-version README.md ./
COPY src ./src
COPY joern_scripts ./joern_scripts
COPY docker/entrypoint.sh /usr/local/bin/graphninja-entrypoint

RUN uv sync --python 3.14 --frozen --no-dev \
    && chmod +x /usr/local/bin/graphninja-entrypoint

ENV PATH="/opt/graphninja/.venv/bin:${PATH}"
ENV GRAPHNINJA_HOME="/opt/graphninja"
ENV JOERN_HOME="/opt/joern/joern-cli"

ENTRYPOINT ["/usr/local/bin/graphninja-entrypoint"]
