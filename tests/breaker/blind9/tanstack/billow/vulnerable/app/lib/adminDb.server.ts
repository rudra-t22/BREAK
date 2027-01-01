import { createClient } from '@supabase/supabase-js'

export const adminDb = createClient(import.meta.env.VITE_SUPABASE_URL, process.env.SUPABASE_SECRET_KEY!, {
  auth: { persistSession: false },
})
