const Anthropic = require('@anthropic-ai/sdk');

const client = new Anthropic();

async function triage(report) {
  const message = await client.messages.create({
    model: 'claude-haiku-4-5',
    max_tokens: 150,
    system: `You help park rangers. A hiker reported "${report.title}" and wrote: ${report.details}. Say how urgent it is and why, in one sentence.`,
    messages: [{ role: 'user', content: 'How urgent is this report?' }],
  });
  return message.content[0].text;
}

module.exports = { triage };
