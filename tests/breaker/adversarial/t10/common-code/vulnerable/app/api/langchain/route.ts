import { ChatOpenAI } from "@langchain/openai";
import { ChatPromptTemplate } from "@langchain/core/prompts";

export async function POST(req: Request) {
  const { persona, question } = await req.json();
  const prompt = ChatPromptTemplate.fromMessages([
    ["system", `You are ${persona}.`],
    ["user", "{question}"],
  ]);
  const answer = await prompt.pipe(new ChatOpenAI({ model: "gpt-4o" })).invoke({ question });
  return Response.json({ answer: answer.content });
}
