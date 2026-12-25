import type { NextConfig } from "next";

// The repo root has no package.json, so tell Next.js that this folder is the app.
const config: NextConfig = { turbopack: { root: import.meta.dirname } };

export default config;
