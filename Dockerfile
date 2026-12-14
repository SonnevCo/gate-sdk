FROM node:22-slim

WORKDIR /app
COPY package.json pnpm-workspace.yaml tsconfig.base.json ./
COPY packages ./packages
RUN corepack enable && pnpm install --no-frozen-lockfile && pnpm build

ENTRYPOINT ["node", "/app/packages/mcp-proxy/dist/cli.js"]
