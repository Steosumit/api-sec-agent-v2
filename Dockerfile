FROM mcr.microsoft.com/playwright/python:v1.53.0-noble

WORKDIR /app

# Install ffuf (not available in Ubuntu apt)
ARG FFUF_VERSION=2.1.0
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && curl -fsSL "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz" -o /tmp/ffuf.tar.gz \
    && tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf \
    && chmod +x /usr/local/bin/ffuf \
    && rm -f /tmp/ffuf.tar.gz \
    && rm -rf /var/lib/apt/lists/*

# Install nuclei (optional but recommended for the verification sandbox)
ARG NUCLEI_VERSION=3.11.0
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates unzip \
    && curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" -o /tmp/nuclei.zip \
    && unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei \
    && chmod +x /usr/local/bin/nuclei \
    && rm -f /tmp/nuclei.zip \
    && rm -rf /var/lib/apt/lists/*

# Install Node.js 22 LTS (playwright/python image ships Python only, no Node)
ARG NODE_MAJOR=22
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Install @playwright/mcp (Node MCP server)
RUN npm install -g @playwright/mcp

# Install the Chromium build matching the Playwright version bundled with @playwright/mcp
# (MCP ships an alpha Playwright build, so its browser is not in the base image).
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN PW_PKG="$(npm root -g)/@playwright/mcp/node_modules/playwright/package.json" \
    && PW_VER="$(node -e "console.log(require(process.argv[1]).version)" "$PW_PKG")" \
    && echo "Installing Chromium for playwright ${PW_VER}" \
    && npx -y "playwright@${PW_VER}" install chromium

# Python dependencies via uv
COPY pyproject.toml uv.lock ./
RUN pip install --no-cache-dir uv && uv sync --frozen --no-dev

# Application code
COPY src ./src
COPY main.py ./main.py
COPY main_web.py ./main_web.py
COPY config ./config
COPY .env.example .env.example

COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

EXPOSE 8080

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["/app/entrypoint.sh"]
