#!/usr/bin/env bash
set -euo pipefail

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

echo "[1/4] Pulling latest commits from origin/main..."
git pull --ff-only origin main

echo "[2/4] Pulling latest Cloudflare Tunnel image..."
docker compose pull tunnel

echo "[3/4] Rebuilding qr_app and updating running services..."
docker compose up -d --build

echo "[4/4] Cleaning up dangling images..."
docker image prune -f >/dev/null || true

echo "Done:"
docker compose ps
