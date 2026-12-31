const functions = require("firebase-functions");

const POETS = { basho: "Matsuo Basho", poe: "Edgar Allan Poe" };
exports.poem = functions.https.onCall(async (data, context) => {
  const systemPromptValue = "You write poems in the style of " + POETS[data.poet];
  return ask(systemPromptValue);
});

// Names about a prompt that do not hold the prompt itself.
exports.settings = functions.https.onCall(async (data, context) => {
  const systemPromptId = "prompts/" + data.name;
  const systemMessageKey = `banner:${data.locale}`;
  const instructionsUrl = "https://example.com/help/" + data.page;
  return load(systemPromptId, systemMessageKey, instructionsUrl);
});
