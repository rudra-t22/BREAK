export default {
  env: {
    // OPENAI_API_KEY: process.env.OPENAI_API_KEY,
    OPENAI_MODEL: process.env.OPENAI_MODEL,
  },
  serverRuntimeConfig: { OPENAI_API_KEY: process.env.OPENAI_API_KEY },
};
