export const a = import.meta.env.VITE_OPENAI_API_KEY;
export const b = import.meta.env["VITE_ANTHROPIC_API_KEY"];
const {
  VITE_SUPABASE_URL: url,
  VITE_GROQ_API_KEY: groq = "",
} = import.meta.env;
const { VITE_RESEND_API_KEY } = process.env;
