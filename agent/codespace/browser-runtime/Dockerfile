FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
WORKDIR /runtime
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund && PLAYWRIGHT_BROWSERS_PATH=/browser node node_modules/playwright/cli.js install --with-deps chromium --no-shell && chmod -R a+rX /browser /runtime
COPY bridge.mjs human-input.mjs navigation-permissions.mjs navigation-permission-bridge.mjs native-profile-close.mjs /runtime/
USER node
ENV PLAYWRIGHT_BROWSERS_PATH=/browser HOME=/tmp
ENTRYPOINT ["node","/runtime/bridge.mjs"]
