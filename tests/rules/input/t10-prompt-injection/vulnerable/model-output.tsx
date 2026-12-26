export async function POST(req: Request) {
  const { question } = await req.json();
  const { text } = await generateText({ model, prompt: question });
  const result = eval(text); // finding
  const calculate = new Function("x", `return ${text}`); // finding
  await execAsync(text); // finding
  const { rows } = await pool.query(text); // finding
  await supabase.rpc("run_sql", { query: text }); // finding
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages });
  const plan = JSON.parse(completion.choices[0].message.content);
  await prisma.$queryRawUnsafe(plan.sql); // finding
  const message = await anthropic.messages.create({ model: "claude-sonnet", messages });
  childProcess.exec(message.content[0].text); // finding
  const response = await fetch("https://api.anthropic.com/v1/messages", options);
  const page = await response.json();
  return new Response(page.content[0].text, { headers: { "Content-Type": "text/html" } }); // finding (threats 10 and 11)
}

export async function show(box: HTMLElement) {
  const answer = await askOpenAI("Write a poem");
  box.innerHTML = answer; // finding (threats 10 and 11)
}

export const tools = {
  deleteOrder: tool({
    description: "Delete an order",
    inputSchema: z.object({ id: z.string() }),
    execute: async ({ id }) => {
      await prisma.order.delete({ where: { id } }); // finding
      return "deleted";
    },
  }),
  refund: tool({
    description: "Give a refund",
    inputSchema: z.object({ charge: z.string() }),
    execute: async ({ charge }) => stripe.refunds.create({ charge }), // finding
  }),
};

export async function runQuery() {
  const { text } = await generateText({ model, prompt: "Write a filter." });
  await db.execute(sql`select * from orders where ${sql.raw(text)}`); // finding
}

export const approved = tool({
  description: "Refund a payment",
  needsApproval: true,
  execute: async ({ id }) => stripe.refunds.create({ payment_intent: id }), // finding
});
