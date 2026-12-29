const { onCall } = require("firebase-functions/v2/https");
const functions = require("firebase-functions");
const { GoogleGenAI } = require("@google/genai");
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_KEY });

exports.story = onCall({ cors: true }, async (request) => {
  const { hero } = request.data;
  const answer = await ai.models.generateContent({
    model: "gemini-2.5-flash",
    contents: "Tell the story.",
    config: { systemInstruction: `You tell bedtime stories about ${hero}.` },
  });
  return answer.text;
});

exports.poem = functions.https.onCall(async (data, context) => {
  const systemPrompt = "You write poems in the style of " + data.poet;
  return ask(systemPrompt);
});
