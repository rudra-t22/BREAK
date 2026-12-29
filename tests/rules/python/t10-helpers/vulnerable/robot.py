from openai import OpenAI

client = OpenAI()


def talk(rules, words):
    reply = client.responses.create(model="gpt-4o-mini", instructions=rules, input=words)
    text = reply.output_text
    return text
