const functions = require("firebase-functions");

exports.poem = functions.https.onCall(async (data, context) => {
  const systemPromptValue = "You write poems in the style of " + data.poet;
  return ask(systemPromptValue);
});

exports.song = functions.https.onCall(async (data, context) => {
  const instructionsText = `You write songs about ${data.topic}.`;
  return ask(instructionsText);
});
