export async function POST(req: Request) {
  const { persona, question, language, messages } = await req.json();
  await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: `You are ${persona}.` }, // finding
      { role: "user", content: question },
    ],
  });
  await openai.responses.create({ model: "gpt-4o", instructions: "Speak " + language, input: question }); // finding
  await anthropic.messages.create({
    model: "claude-sonnet",
    system: [{ type: "text", text: `Always answer in ${language}` }], // finding
    messages,
  });
  const systemPrompt = `You are a helpful assistant.
    The user describes themselves like this:
    ${persona}
  `; // finding, on the line above
  await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-4o", messages: [{ role: "system", content: systemPrompt }] }),
  });
  const { system } = await req.json();
  return streamText({ model, system, messages }).toTextStreamResponse(); // finding
}

// BREAK can't tell who wrote these values.
export function buildSystemPrompt(company: string, employees: number) {
  return `You work for ${company}, which has ${employees} employees.`; // finding
}

export async function answer({ notes, question }: { notes: string; question: string }) {
  return generateText({ model, system: `Use these notes: ${notes}`, prompt: question }); // finding
}

export async function coach(question: string) {
  const user = await getUser();
  return generateText({ model, system: `About the user: ${user.bio}`, prompt: question }); // finding
}

export async function chain(req: Request) {
  const { persona } = await req.json();
  return ChatPromptTemplate.fromMessages([["system", `You are ${persona}.`]]); // finding
}
