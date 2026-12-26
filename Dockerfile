# syntax=docker/dockerfile:1.7
FROM eclipse-temurin:21-jdk-jammy

ARG JOERN_VERSION=v2.0.448
ARG FASTVULNGNN_HF_REPO=PositiveZ3r0/FastVulnGNN
ARG FASTVULNGNN_HF_FILE=best_model.pt
ARG DEBIAN_FRONTEND=noninteractive

# Install system dependencies required by Joern v2.0.x, Git, and uv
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

# Install pinned Joern v2.0.x CLI + server into /opt/joern
WORKDIR /opt/joern
RUN curl -fsSL "https://github.com/joernio/joern/releases/download/${JOERN_VERSION}/joern-cli.zip" -o joern-cli.zip \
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

# Copy lockfile and install GraphNinja v0.2.0 (including CPU-only PyTorch) reproducibly
WORKDIR /opt/graphninja
COPY pyproject.toml uv.lock .python-version README.md ./
COPY src ./src
COPY joern_scripts ./joern_scripts
COPY models ./models
COPY docker/entrypoint.sh /usr/local/bin/graphninja-entrypoint

RUN uv sync --python 3.14 --frozen --no-dev \
    && chmod +x /usr/local/bin/graphninja-entrypoint

# Bake the pre-trained FastVulnGNN checkpoint from Hugging Face into the container image
RUN mkdir -p /opt/graphninja/models \
    && curl -fsSL "https://huggingface.co/${FASTVULNGNN_HF_REPO}/resolve/main/${FASTVULNGNN_HF_FILE}" \
        -o "/opt/graphninja/models/${FASTVULNGNN_HF_FILE}"

ENV PATH="/opt/graphninja/.venv/bin:${PATH}"
ENV GRAPHNINJA_HOME="/opt/graphninja"
ENV JOERN_HOME="/opt/joern/joern-cli"
ENV GRAPHNINJA_GNN_MODEL_PATH="/opt/graphninja/models/best_model.pt"
ENV GRAPHNINJA_JOERN_SCRIPT_PATH="/opt/graphninja/joern_scripts/export_pr_cpgs.sc"

ENTRYPOINT ["/usr/local/bin/graphninja-entrypoint"]
