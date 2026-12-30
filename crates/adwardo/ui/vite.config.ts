import { defineConfig } from "vite"

export default defineConfig({
  build: {
    modulePreload: false,
    rolldownOptions: {
      // TanStack's "use client" directives have no effect in a browser-only bundle.
      checks: {moduleLevelDirective: false},
      output: {
        entryFileNames: "ui.js",
        assetFileNames: "ui[extname]",
      },
    },
  },
})
