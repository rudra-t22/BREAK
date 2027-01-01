import { createServerClient } from '@supabase/ssr'
import { createClient } from '@supabase/supabase-js'
import { getCookies, setCookie } from '@tanstack/react-start/server'

export function getAdmin() {
  return createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)
}

export async function requireUser() {
  const client = createServerClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!, {
    cookies: {
      getAll: () => Object.entries(getCookies()).map(([name, value]) => ({ name, value: value ?? '' })),
      setAll: (all) => all.forEach((c) => setCookie(c.name, c.value, c.options)),
    },
  })
  const {
    data: { user },
  } = await client.auth.getUser()
  if (!user) throw new Error('Sign in required')
  return user
}

export async function requireModerator() {
  const user = await requireUser()
  const { data } = await getAdmin().from('gardeners').select('kind').eq('id', user.id).single()
  if (data?.kind !== 'moderator') throw new Error('Moderators only')
  return user
}
