import { createClient } from "@supabase/supabase-js";

export const db = createClient(
  import.meta.env.VITE_SUPABASE_URL,
  import.meta.env.VITE_SUPABASE_ANON_KEY,
);
const { VITE_SUPABASE_PUBLISHABLE_KEY, VITE_STRIPE_PUBLISHABLE_KEY: stripe } = import.meta.env;
const { OPENAI_API_KEY } = process.env;
// import.meta.env.VITE_OPENAI_API_KEY was here
const on = import.meta.env.VITE_ADMIN_PASSWORD === "true";
const pem = process.env.MY_PUBLIC_SIGNING_KEY;
