import { existsSync } from "node:fs";
import path from "path";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";
import { VitePWA } from "vite-plugin-pwa";
import react from "@vitejs/plugin-react";
import { RuntimeCaching } from "workbox-build";

const mb = 1024 ** 2;

function generateExternalCache(
  pattern: string | RegExp,
  name: string,
): RuntimeCaching {
  return {
    urlPattern: pattern,
    handler: "CacheFirst",
    options: {
      cacheName: name,
      expiration: {
        maxEntries: 10,
        maxAgeSeconds: 60 * 60 * 24 * 365, // <== 365 days
      },
      cacheableResponse: {
        statuses: [0, 200],
      },
    },
  };
}

function hasV64Assets(bits: 32 | 64): boolean {
  const directory = path.resolve(import.meta.dirname, "public", String(bits));
  return [
    "analyzer.js",
    "analyzer.wasm",
    "v64-cpu/v64-cpu.wasm",
    "v64-cpu/tools/v64-cpu.mjs",
    "v64-cpu/src/const.js",
  ].every((asset) => existsSync(path.join(directory, asset)));
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    VitePWA({
      injectRegister: false,
      registerType: "autoUpdate",
      manifest: {
        theme_color: "#0279E8",
        background_color: "#141416",
      },
      workbox: {
        skipWaiting: true,
        clientsClaim: true,
        maximumFileSizeToCacheInBytes: 256 * mb,
        cleanupOutdatedCaches: true,
        globPatterns: ["**/*.{js,mjs,css,html,woff,woff2,wasm}"],
        globIgnores: ["root.zip"],
        navigateFallbackDenylist: [/^\/root\.zip$/],
        runtimeCaching: [
          generateExternalCache(
            /^https:\/\/momo5502\.com\/.*/i,
            "momo5502-cache",
          ),
          generateExternalCache(
            /^https:\/\/img\.youtube\.com\/.*/i,
            "youtube-img-cache",
          ),
        ],
      },
    }),
  ],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
  },
  define: {
    "import.meta.env.VITE_BUILD_TIME": JSON.stringify(Date.now()),
    "import.meta.env.VITE_V64_WASM32": JSON.stringify(String(hasV64Assets(32))),
    "import.meta.env.VITE_V64_WASM64": JSON.stringify(String(hasV64Assets(64))),
  },
});
