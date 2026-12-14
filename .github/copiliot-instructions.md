# Project Context & Architecture
This repository is a self-hosted web hub designed to run on a low-power home Linux laptop behind Caddy (basic auth) and Tailscale Funnel.

## Core Tech Stack
- **Frontend UI:** Plain HTML5, Vanilla JavaScript (ES6+), and Tailwind CSS via CDN (`<script src="https://tailwindcss.com"></script>`). Do NOT introduce React, Vue, Vite, Webpack, or TypeScript build steps for the frontend.
- **Backend Server:** Node.js (Express or Fastify) listening strictly on `127.0.0.1:8080`.
- **Web Proxy:** Scramjet + Epoxy/Wisp transport (`@mercuryworkshop/scramjet`, `@mercuryworkshop/epoxy-transport`, `@mercuryworkshop/wisp-js`) isolated inside `/public/proxy/`.
- **Emulators & Games:** Client-side WebAssembly (`v86` in `/public/v86/` and `Ruffle` + HTML5/Wasm web ports in `/public/games/`). Keep all execution 100% client-side in the browser.
- **Reverse Proxy & Auth:** Caddy (`Caddyfile`) listening on `:3000` with `basic_auth` using environment variables (`{$PROXY_USER}` and `{$PROXY_PASS_HASH}`).

## UI & Design Guidelines
- **Theme:** Sleek dark mode using Tailwind `slate-950` backgrounds, `slate-900` cards/headers, `slate-800` borders, and `indigo-500`/`indigo-600` accents.
- **Navigation Pattern:** 
- **Modular Data:** Store game and bookmark lists as clean JSON/JS arrays (`games-data.js`) that dynamically render responsive Tailwind cards with search and category filtering.

## Strict Rules & Constraints
1. **No Hardcoded Secrets:** Never write plain-text passwords, bcrypt hashes, API keys, or Tailscale auth keys into any code file. Always read from `.env`.
2. **Service Worker Safety:** Keep Scramjet's Service Worker scoped strictly to `/proxy/` so it does not intercept or break local static assets in `/games/` or `/v86/`.
3. **Low Resource Overhead:** Never add server-side video encoding, headless browsers, or heavy background polling. Offload all rendering and emulation to the client browser.
4. **Code Style:** Keep files small, modular, and well-commented so individual components are easy to edit manually.
5. **Formatting:** When making a new area or page render that in a new html file