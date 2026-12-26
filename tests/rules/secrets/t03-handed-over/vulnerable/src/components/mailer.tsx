'use client'

export function Mailer({ title, token }: { title: string; token: string }) {
  return <button onClick={() => fetch("/mail", { headers: { token } })}>{title}</button>;
}
