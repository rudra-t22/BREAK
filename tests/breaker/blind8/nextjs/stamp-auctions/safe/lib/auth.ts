import { betterAuth } from 'better-auth'
import { drizzleAdapter } from 'better-auth/adapters/drizzle'
import { headers } from 'next/headers'
import { db } from '@/db'

export const auth = betterAuth({
  database: drizzleAdapter(db, { provider: 'pg' }),
  emailAndPassword: { enabled: true, minPasswordLength: 10 },
  user: {
    additionalFields: {
      role: { type: 'string', required: false, defaultValue: 'collector', input: false },
    },
  },
})

export async function getUser() {
  const found = await auth.api.getSession({ headers: await headers() })
  return found?.user ?? null
}
