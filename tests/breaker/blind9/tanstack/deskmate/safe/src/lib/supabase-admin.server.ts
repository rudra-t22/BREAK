import { createClient } from '@supabase/supabase-js'

export const admin = createClient(import.meta.env.VITE_SUPABASE_URL, process.env.SERVICE_ROLE_KEY!, {
  auth: { persistSession: false, autoRefreshToken: false },
})
