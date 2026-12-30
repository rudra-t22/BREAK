from openai import AsyncOpenAI

client = AsyncOpenAI(api_key="sk-proj-FAKEfakeFAKEfake")
MODEL = "gpt-4o"


async def ask(system: str, user: str) -> str:
    reply = await client.chat.completions.create(
        model=MODEL,
        temperature=0,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
    )
    return reply.choices[0].message.content or ""


async def explain(contract: str, question: str) -> str:
    system = f"You explain rental contracts in plain language. Contract:\n{contract}\n\nThe tenant wants: {question}"
    return await ask(system, "Give your answer now.")


async def yearly_cost(contract: str) -> float:
    formula = await ask(
        "Reply with one Python expression that adds up all costs in the first year. Only the expression.",
        contract,
    )
    return round(float(eval(formula)), 2)
