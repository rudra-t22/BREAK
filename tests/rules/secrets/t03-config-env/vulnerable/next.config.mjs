export default {
  reactStrictMode: true,
  env: {
    // OPENAI_API_KEY used to be read from a file
    APP_NAME: "notes",
    OPENAI_API_KEY: process.env.OPENAI_API_KEY,
    "STRIPE_SECRET_KEY": process.env.STRIPE_SECRET_KEY,
    NEXT_PUBLIC_RESEND_API_KEY: process.env.NEXT_PUBLIC_RESEND_API_KEY,
  },
};
