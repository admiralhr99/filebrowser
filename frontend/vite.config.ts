import { globSync, readFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { defineConfig, type Plugin } from "vite";
import vue from "@vitejs/plugin-vue";
import VueI18nPlugin from "@intlify/unplugin-vue-i18n/vite";
import legacy from "@vitejs/plugin-legacy";
import { compression } from "vite-plugin-compression2";

// aceAssets adds the modes, themes and so on that the editor loads when it needs
// them, so that they do not have to come from another server. As the backend only
// serves compressed scripts, the originals are left out: they take up 10 MB.
function aceAssets(): Plugin {
  const root = path.resolve(__dirname, "node_modules/ace-builds");
  return {
    name: "ace-assets",
    apply: "build",
    generateBundle() {
      const { version } = JSON.parse(
        readFileSync(path.join(root, "package.json"), "utf-8")
      );
      const cwd = path.join(root, "src-min-noconflict");
      const pattern = "{{ext,mode,theme,worker}-*,snippets/*}.js";
      for (const file of globSync(pattern, { cwd })) {
        this.emitFile({
          type: "asset",
          fileName: `assets/ace-${version}/${file.replaceAll("\\", "/")}.gz`,
          source: gzipSync(readFileSync(path.join(cwd, file)), { level: 9 }),
        });
      }
    },
  };
}

const plugins = [
  vue(),
  VueI18nPlugin({
    include: [path.resolve(__dirname, "./src/i18n/**/*.json")],
  }),
  legacy({
    // defaults already drop IE support
    targets: ["defaults"],
  }),
  aceAssets(),
  compression({ include: /\.js$/, deleteOriginalAssets: false }),
];

const resolve = {
  alias: {
    // vue: "@vue/compat",
    "@/": `${path.resolve(__dirname, "src")}/`,
  },
};

// https://vitejs.dev/config/
export default defineConfig(({ command }) => {
  if (command === "serve") {
    return {
      plugins,
      resolve,
      server: {
        proxy: {
          "/api/command": {
            target: "ws://127.0.0.1:8080",
            ws: true,
          },
          "/api": "http://127.0.0.1:8080",
        },
      },
    };
  } else {
    // command === 'build'
    return {
      plugins,
      resolve,
      base: "",
      build: {
        rollupOptions: {
          input: {
            index: path.resolve(__dirname, "./public/index.html"),
          },
          output: {
            manualChunks: (id) => {
              // bundle dayjs files in a single chunk
              // this avoids having small files for each locale
              if (id.includes("dayjs/")) {
                return "dayjs";
                // bundle i18n in a separate chunk
              } else if (id.includes("i18n/")) {
                return "i18n";
              }
            },
          },
        },
      },
      experimental: {
        renderBuiltUrl(filename, { hostType }) {
          if (hostType === "js") {
            return { runtime: `window.__prependStaticUrl("${filename}")` };
          } else if (hostType === "html") {
            return `[{[ .StaticURL ]}]/${filename}`;
          } else {
            return { relative: true };
          }
        },
      },
    };
  }
});
