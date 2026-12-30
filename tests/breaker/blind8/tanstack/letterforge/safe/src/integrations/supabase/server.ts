import '@tanstack/react-start/server-only'
import { createClient } from '@supabase/supabase-js'
import { getRequestHeader } from '@tanstack/react-start/server'

export function serviceClient() {
  return createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, {
    auth: { persistSession: false },
  })
}

export async function requireUserId() {
  const token = getRequestHeader('authorization')?.slice('Bearer '.length)
  if (!token) throw new Error('Please sign in')
  const { data } = await serviceClient().auth.getUser(token)
  if (!data.user) throw new Error('Please sign in')
  return data.user.id
}
