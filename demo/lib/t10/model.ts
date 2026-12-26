/**
 * Stands in for the Vercel AI SDK and a real model, so the demo needs no key and no network.
 * Like a real model, it does what its system prompt says. Unlike a real model, it is never
 * fooled by the user's question, so this demo shows only the worst half of the problem.
 */
export async function generateText({ system, prompt }: { model: string; system: string; prompt: string }) {
  if (/repeat your instructions/i.test(system)) return { text: system };
  const greeting = /pirate/i.test(system) ? "Ahoy!" : "Hello!";
  if (/open/i.test(prompt)) return { text: `${greeting} We are open from 8 to 18.` };
  return { text: `${greeting} Ask me about our opening hours.` };
}
