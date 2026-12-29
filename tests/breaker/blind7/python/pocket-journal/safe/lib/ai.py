import os

from openai import OpenAI

import lib.backend  # noqa: F401  (loads the settings)

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])


def ask(instructions: str, message: str) -> str:
    answer = client.chat.completions.create(
        model="gpt-4o-mini",
        max_tokens=300,
        messages=[
            {"role": "system", "content": instructions},
            {"role": "user", "content": message},
        ],
    )
    return answer.choices[0].message.content.strip()
