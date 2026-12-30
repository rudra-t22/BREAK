import Anthropic from "@anthropic-ai/sdk";
import { createClient } from "@supabase/supabase-js";

const { SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, ANTHROPIC_API_KEY } = process.env;
if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !ANTHROPIC_API_KEY) {
  throw new Error("Check your environment variables");
}

// Server only: this client skips row level security
export const db = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
export const claude = new Anthropic({ apiKey: ANTHROPIC_API_KEY });
