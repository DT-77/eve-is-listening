import { defineConfig, type Plugin } from "vite";

/**
 * Inline the JS bundle and CSS into index.html so dist/ is one self-contained file.
 * Why: Vite emits `<script type="module" crossorigin src=...>`. In a sandboxed iframe
 * (origin "null") or on a host without CORS headers, the browser refuses that script and
 * the game renders as a black box. An inline script has nothing to fetch, so it always runs.
 */
function inlineBundle(): Plugin {
  return {
    name: "inline-bundle",
    apply: "build",
    enforce: "post",
    generateBundle(_options, bundle) {
      const html = bundle["index.html"];
      if (!html || html.type !== "asset") return;
      let page = String(html.source);

      for (const [name, file] of Object.entries(bundle)) {
        if (file.type === "chunk" && file.isEntry) {
          const code = file.code.replace(/<\/script/gi, "<\\/script"); // can't close the tag early
          const tag = new RegExp(`<script type="module" crossorigin src="[^"]*${escape(file.fileName)}"></script>`);
          if (!tag.test(page)) this.error(`inline-bundle: script tag for ${file.fileName} not found`);
          page = page.replace(tag, () => `<script type="module">${code}</script>`);
          delete bundle[name];
        } else if (file.type === "asset" && file.fileName.endsWith(".css")) {
          const tag = new RegExp(`<link rel="stylesheet" crossorigin href="[^"]*${escape(file.fileName)}">`);
          if (!tag.test(page)) this.error(`inline-bundle: stylesheet tag for ${file.fileName} not found`);
          page = page.replace(tag, () => `<style>${String(file.source)}</style>`);
          delete bundle[name];
        }
      }
      html.source = page;
    },
  };
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export default defineConfig({
  // Relative URLs so dist/ also works from any subpath.
  base: "./",
  // assetsDir "": the CSS is inlined into index.html, so its url()s must be relative to that.
  build: { modulePreload: false, assetsDir: "" },
  plugins: [inlineBundle()],
});
