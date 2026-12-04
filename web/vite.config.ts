import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The Go server embeds internal/web/assets and serves it at "/", so the build
// writes straight into that directory. base "./" keeps the asset URLs relative
// to whichever path the control API is mounted on.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  base: "./",
  resolve: {
    alias: { "@": new URL("./src", import.meta.url).pathname },
  },
  build: {
    // Nested inside the embedded tree: the Go server already serves
    // internal/web/assets at "/", so the new SPA is reachable at "/next/"
    // while the legacy dashboard keeps the root until the cutover.
    outDir: "../internal/web/assets/next",
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        // Split stable vendor code into its own long-lived chunks so a UI
        // change doesn't bust the browser cache for React/Radix/icons.
        manualChunks(id) {
          if (!id.includes("node_modules")) return undefined;
          const p = id.replace(/\\/g, "/");
          if (/\/node_modules\/(react|react-dom|scheduler)\//.test(p)) return "vendor-react";
          if (p.includes("/node_modules/@radix-ui/")) return "vendor-radix";
          if (p.includes("/node_modules/lucide-react/")) return "vendor-icons";
          return undefined;
        },
      },
    },
  },
});
