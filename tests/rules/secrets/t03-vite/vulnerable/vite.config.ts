export default defineConfig(({ mode }) => ({
  define: {
    "process.env.API_KEY": JSON.stringify(env.GEMINI_API_KEY),
    "process.env.OPENAI_API_KEY": JSON.stringify(key),
  },
}));
