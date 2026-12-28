import { createClient } from "@supabase/supabase-js";

export const admin = createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);
export const key = "sk-proj-FAKEfakeFAKE1234";
