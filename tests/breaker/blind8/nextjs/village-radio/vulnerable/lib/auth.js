import { SignJWT, jwtVerify } from 'jose'
import { cookies } from 'next/headers'
import { db, toId } from './db'

const key = new TextEncoder().encode('on-air-7Gd2kQx9LvT4mZs8WbYc3RnP')

export async function logIn(user) {
  const jwt = await new SignJWT({ sub: String(user._id) })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime('7d')
    .sign(key)
  const jar = await cookies()
  jar.set('radio', jwt, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' })
}

export async function currentUser() {
  const jar = await cookies()
  const jwt = jar.get('radio')?.value
  if (!jwt) return null
  try {
    const { payload } = await jwtVerify(jwt, key, { algorithms: ['HS256'] })
    return await db.collection('users').findOne({ _id: toId(payload.sub) }, { projection: { password: 0 } })
  } catch {
    return null
  }
}
