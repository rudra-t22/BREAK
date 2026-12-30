import { createMiddleware } from "hono/factory";
import { getCookie, setCookie } from "hono/cookie";
import type { Context } from "hono";
import type { AppEnv, Sleeper } from "./types";

const hex = (bytes: ArrayBuffer | Uint8Array) =>
  [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");

export const randomHex = (size: number) => hex(crypto.getRandomValues(new Uint8Array(size)));

export async function hashPassword(password: string, salt: string) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100000 },
    key,
    256
  );
  return hex(bits);
}

export async function startSession(c: Context<AppEnv>, sleeperId: string) {
  const token = randomHex(32);
  const week = 7 * 24 * 3600;
  await c.env.DB.prepare("INSERT INTO sessions VALUES (?, ?, ?)")
    .bind(token, sleeperId, Date.now() + week * 1000)
    .run();
  setCookie(c, "night", token, { httpOnly: true, secure: true, sameSite: "Lax", maxAge: week, path: "/" });
}

export const sleeperOnly = createMiddleware<AppEnv>(async (c, next) => {
  const sleeper = await c.env.DB.prepare(
    `SELECT s.id, s.nickname, s.readings_left FROM sessions x JOIN sleepers s ON s.id = x.sleeper_id
     WHERE x.token = ? AND x.expires_at > ?`
  )
    .bind(getCookie(c, "night") ?? "", Date.now())
    .first<Sleeper>();
  if (!sleeper) return c.json({ error: "Log in to continue" }, 401);
  c.set("sleeper", sleeper);
  await next();
});
