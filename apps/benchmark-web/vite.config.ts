import vinext from "vinext";
import { defineConfig, loadEnv } from "vite";
import hostingConfig from "./.openai/hosting.json";
import { sites } from "./build/sites-vite-plugin";

const SITE_CREATOR_PLACEHOLDER_DATABASE_ID =
  "00000000-0000-4000-8000-000000000000";

const { d1, r2 } = hostingConfig;

// macOS Seatbelt blocks FSEvents, so Codex previews need polling for HMR.
const isCodexSeatbeltSandbox = process.env.CODEX_SANDBOX === "seatbelt";

const localBindingConfig = {
  main: "./worker/index.ts",
  compatibility_flags: ["nodejs_compat"],
  d1_databases: d1
    ? [
        {
          binding: d1,
          database_name: "site-creator-d1",
          database_id: SITE_CREATOR_PLACEHOLDER_DATABASE_ID,
        },
      ]
    : [],
  r2_buckets: r2
    ? [
        {
          binding: r2,
          bucket_name: "site-creator-r2",
        },
      ]
    : [],
};

export default defineConfig(async ({ command, mode }) => {
  const localAutoLogin = command === "serve"
    ? process.env.SYLPH_TR_LOCAL_AUTO_LOGIN ?? loadEnv(mode, process.cwd(), "SYLPH_TR_LOCAL_AUTO_LOGIN").SYLPH_TR_LOCAL_AUTO_LOGIN ?? "0"
    : "0";
  // Keep Wrangler and Miniflare state project-local. These are non-secret tool
  // settings; application environment belongs in ignored `.env*` files.
  process.env.WRANGLER_WRITE_LOGS ??= "false";
  process.env.WRANGLER_LOG_PATH ??= ".wrangler/logs";
  process.env.MINIFLARE_REGISTRY_PATH ??= ".wrangler/registry";

  // Wrangler snapshots its log path while the Cloudflare plugin is imported.
  const { cloudflare } = await import("@cloudflare/vite-plugin");

  return {
    server: isCodexSeatbeltSandbox
      ? { watch: { useFsEvents: false, usePolling: true } }
      : undefined,
    plugins: [
      vinext(),
      sites(),
      cloudflare({
        viteEnvironment: { name: "rsc", childEnvironments: ["ssr"] },
        config: {
          ...localBindingConfig,
          // The local Worker does not inherit the Node launcher's environment.
          // Forward only its server-side session token during development;
          // never embed it in a production build or VITE_/NEXT_PUBLIC_ values.
          vars: command === "serve" && process.env.SYLPH_TR_CONSOLE_TOKEN
            ? { SYLPH_TR_CONSOLE_TOKEN: process.env.SYLPH_TR_CONSOLE_TOKEN,
                SYLPH_TR_LOCAL_SESSION_TOKEN: process.env.SYLPH_TR_LOCAL_SESSION_TOKEN ?? "",
                SYLPH_TR_BACKEND_URL: process.env.SYLPH_TR_BACKEND_URL ?? "http://127.0.0.1:8788",
                SYLPH_TR_PROXY_AUTH_MODE: process.env.SYLPH_TR_PROXY_AUTH_MODE ?? "local",
                SYLPH_TR_LOCAL_AUTO_LOGIN: localAutoLogin }
            : {},
        },
      }),
    ],
  };
});
