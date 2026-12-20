# syntax=docker/dockerfile:1.7
FROM eclipse-temurin:21-jdk-jammy

ARG JOERN_VERSION=latest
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

# Install uv from the official Astral image
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

# Install Joern CLI + server into /opt/joern
WORKDIR /opt/joern
RUN if [ "$JOERN_VERSION" = "latest" ]; then \
        curl -fsSL "https://github.com/joernio/joern/releases/latest/download/joern-cli.zip" -o joern-cli.zip; \
    else \
        curl -fsSL "https://github.com/joernio/joern/releases/download/${JOERN_VERSION}/joern-cli.zip" -o joern-cli.zip; \
    fi \
    && unzip -q joern-cli.zip \
    && rm -f joern-cli.zip \
    && chmod +x /opt/joern/joern-cli/joern* /opt/joern/joern-cli/c2cpg.sh

ENV PATH="/opt/joern/joern-cli:${PATH}"
ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy
ENV UV_PYTHON_INSTALL_DIR=/opt/python

# Install Python 3.14 via uv
RUN uv python install 3.14

# Copy and install GraphNinja
WORKDIR /opt/graphninja
COPY pyproject.toml .python-version README.md ./
COPY src ./src
COPY joern_scripts ./joern_scripts
COPY docker/entrypoint.sh /usr/local/bin/graphninja-entrypoint

RUN uv sync --python 3.14 --no-dev \
    && chmod +x /usr/local/bin/graphninja-entrypoint

ENV PATH="/opt/graphninja/.venv/bin:${PATH}"
ENV GRAPHNINJA_HOME="/opt/graphninja"
ENV JOERN_HOME="/opt/joern/joern-cli"

ENTRYPOINT ["/usr/local/bin/graphninja-entrypoint"]
