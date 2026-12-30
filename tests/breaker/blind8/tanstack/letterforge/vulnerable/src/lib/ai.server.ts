const GATEWAY_URL = 'https://ai.gateway.example/v1/chat/completions'
const GATEWAY_KEY = 'sk-proj-FAKEfakeFAKEfake'

type Message = { role: 'system' | 'user'; content: string }

export async function chat(messages: Message[]): Promise<string> {
  const res = await fetch(GATEWAY_URL, {
    method: 'POST',
    headers: { Authorization: `Bearer ${GATEWAY_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: 'gpt-4o-mini', max_tokens: 900, messages }),
  })
  if (!res.ok) throw new Error(`AI gateway answered ${res.status}`)
  const json = await res.json()
  return json.choices[0].message.content
}
