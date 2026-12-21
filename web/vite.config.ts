import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

/**
 * Zero-dependency build-time W3C Subresource Integrity (SHA-384) injector.
 * Pins every built local `/assets/*.js` and `/assets/*.css` reference in `dist/index.html`
 * with `integrity="sha384-..." crossorigin="anonymous"` so CDN/edge tampering fails closed.
 */
function argusSubresourceIntegrityPlugin(): Plugin {
  let outDir = "dist";
  return {
    name: "argus-sri-sha384",
    apply: "build",
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir);
    },
    closeBundle() {
      const indexPath = path.join(outDir, "index.html");
      if (!fs.existsSync(indexPath)) return;
      let html = fs.readFileSync(indexPath, "utf8");

      const hashAsset = (assetHref: string): string | null => {
        if (!assetHref.startsWith("/") || assetHref.startsWith("//")) return null;
        const cleanRel = assetHref.replace(/^\/+/, "").split("?")[0];
        const fullPath = path.resolve(outDir, cleanRel);
        if (!fullPath.startsWith(outDir + path.sep) || !fs.existsSync(fullPath)) return null;
        const digest = crypto.createHash("sha384").update(fs.readFileSync(fullPath)).digest("base64");
        return `sha384-${digest}`;
      };

      html = html.replace(
        /<script\b([^>]*?)\bsrc="([^"]+)"([^>]*)><\/script>/g,
        (full, pre: string, src: string, post: string) => {
          if (/\bintegrity=/.test(full)) return full;
          const sri = hashAsset(src);
          if (!sri) return full;
          const hasCrossOrigin = /\bcrossorigin\b/.test(full);
          const co = hasCrossOrigin ? "" : ' crossorigin="anonymous"';
          return `<script${pre}src="${src}" integrity="${sri}"${co}${post}></script>`;
        },
      );

      html = html.replace(
        /<link\b([^>]*?)\bhref="([^"]+\.css)"([^>]*)\/?>/g,
        (full, pre: string, href: string, post: string) => {
          if (/\bintegrity=/.test(full)) return full;
          const sri = hashAsset(href);
          if (!sri) return full;
          const hasCrossOrigin = /\bcrossorigin\b/.test(full);
          const co = hasCrossOrigin ? "" : ' crossorigin="anonymous"';
          return `<link${pre}href="${href}" integrity="${sri}"${co}${post}>`;
        },
      );

      fs.writeFileSync(indexPath, html.replace(/\r\n/g, "\n"), "utf8");
    },
  };
}

export default defineConfig({
  plugins: [react(), argusSubresourceIntegrityPlugin()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/v1": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
      "/inspector": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
      "/health": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
      "/llms.txt": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
  },
});
