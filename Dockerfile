# Build stage
FROM node:20-alpine AS builder

WORKDIR /app

# Install pnpm
RUN npm install -g pnpm@10.32.1

# Copy dependency definition files
COPY package.json pnpm-lock.yaml* ./

# Install dependencies (including devDependencies for TypeScript compilation)
RUN pnpm install --frozen-lockfile

# Copy TypeScript configuration and source files
COPY tsconfig.json ./
COPY src/ ./src/
COPY keys/ ./keys/

# Compile TypeScript to JavaScript (dist/)
RUN pnpm build

# Production runner stage
FROM node:20-alpine AS runner

WORKDIR /app

RUN npm install -g pnpm@10.32.1

ENV NODE_ENV=production
ENV PORT=3001
ENV HOST=0.0.0.0

# Copy package descriptors
COPY package.json pnpm-lock.yaml* ./

# Install only production dependencies
RUN pnpm install --prod --frozen-lockfile

# Copy build artifacts and keys from builder
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/keys ./keys

EXPOSE 3001

CMD ["node", "dist/server.js"]
