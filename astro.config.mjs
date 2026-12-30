import fs from "node:fs";
import { defineConfig } from "astro/config";
import tailwindcss from "@tailwindcss/vite";
import expressiveCode from "astro-expressive-code";
import sitemap from "@astrojs/sitemap";
import pagefind from "astro-pagefind";
import remarkMermaid from "./src/plugins/remark-mermaid.mjs";

const yaraGrammar = JSON.parse(
  fs.readFileSync(new URL("./src/grammars/yara.tmLanguage.json", import.meta.url), "utf-8")
);

export default defineConfig({
  site: "https://bitsofbinary.github.io",
  output: "static",
  markdown: {
    remarkPlugins: [remarkMermaid],
  },
  integrations: [
    expressiveCode({
      themes: ["vitesse-dark", "vitesse-light"],
      useDarkModeMediaQuery: false,
      themeCssSelector: (theme) => (theme.type === "dark" ? ".dark" : ":root:not(.dark)"),
      styleOverrides: {
        borderRadius: "0.25rem",
        borderColor: "var(--border-subtle)",
        codeBackground: "var(--bg-code)",
        codeFontFamily:
          "'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
        codeFontSize: "0.84rem",
        frames: {
          frameBoxShadowCssValue: "none",
          editorActiveTabBackground: "var(--bg-code)",
          terminalTitlebarBackground: "var(--bg-surface)",
        },
      },
      shiki: {
        langs: [yaraGrammar],
      },
    }),
    sitemap(),
    pagefind(),
  ],
  vite: {
    plugins: [tailwindcss()],
  },
});
