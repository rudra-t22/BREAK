const TONES = { friendly: "Be warm.", formal: "Be polite." };
const TONE_MAP = new Map(Object.entries(TONES));
const LANGUAGES = ["en", "pt"];
const SITE = "Example Shop";
const Body = z.object({ question: z.string(), length: z.enum(["short", "long"]) });
const TOPICS = [{ name: "orders" }, { name: "returns" }];

export async function POST(req: Request) {
  const { tone, language, messages } = await req.json();
  if (!language || !LANGUAGES.includes(language)) return new Response("Unknown language", { status: 400 });
  const { question, length } = Body.parse(await req.json());
  const systemPrompt = `You help customers of ${SITE}. Today is ${new Date().toDateString()}.
    ${TONES[tone]} ${TONE_MAP.get(tone)} Answer in ${language}. Give a ${length} answer.
    Topics: ${TOPICS.map((topic) => topic.name).join(", ")}`;
  const { text } = await generateText({
    model,
    system: systemPrompt,
    messages: [...messages, { role: "user", content: `My question: ${question}` }],
  });
  const year = /[0-9]{4}/.exec(text);
  await pool.query("insert into answers (text, year) values ($1, $2)", [text, year]);
  await prisma.recipe.create({ data: { title: question, instructions: question } });
  await twilio.messages.create({ body: "Hello", to: process.env.PHONE });
  if (text && LANGUAGES.includes(text)) await exec(text);
  return Response.json({ text });
}

export function Chat() {
  const { completion } = useCompletion();
  return (
    <div>
      <p>{completion}</p>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(completion) }} />
    </div>
  );
}

export const tools = {
  weather: tool({
    description: "Get the weather",
    inputSchema: z.object({ city: z.string() }),
    execute: async ({ city }) => getWeather(city),
  }),
};

export async function save(req: Request) {
  const { text } = await generateText({ model, prompt: "Summarize." });
  await db.execute(sql`insert into summaries (body) values (${text})`);
  const insert = sql`insert into drafts (body) values (${text})`;
  await db.execute(insert);
}

export async function write(req: Request) {
  const { mood } = z.object({ mood: z.enum(["calm", "lively"]) }).parse(await req.json());
  return streamText({ model, system: `Write in a ${mood} mood.`, prompt: "Hi" });
}

const QUERIES: Record<string, string> = { newest: "select title from posts order by id desc" };

export async function report() {
  const { text } = await generateText({ model, prompt: "Pick a report." });
  return pool.query(QUERIES[text]); // The answer only picks one of our own queries.
}
