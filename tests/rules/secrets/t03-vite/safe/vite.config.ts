export default defineConfig({
  define: {
    "process.env.API_URL": JSON.stringify(env.API_URL),
    "process.env.OPENAI_API_KEY": JSON.stringify(""),
  },
});
