/** Ask OpenAI a question. Whoever runs this code needs the key. */
export async function askOpenAI(question: string, apiKey: string | undefined): Promise<string> {
  const response = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
    body: JSON.stringify({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: question }],
    }),
  });
  if (!response.ok) throw new Error(`OpenAI answered with status ${response.status}`);
  return (await response.json()).choices[0].message.content;
}
