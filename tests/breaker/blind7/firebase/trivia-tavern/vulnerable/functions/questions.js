const { GoogleGenAI } = require('@google/genai');
const { HttpsError, onCall } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');

const geminiKey = defineSecret('GEMINI_API_KEY');

exports.writeQuestions = onCall({ secrets: [geminiKey] }, async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Pull up a chair first');
  const { topic } = request.data;

  const ai = new GoogleGenAI({ apiKey: geminiKey.value() });
  const response = await ai.models.generateContent({
    model: 'gemini-2.5-flash',
    contents: 'Write the next round.',
    config: {
      systemInstruction: `You write pub quiz rounds of five questions, one per line, no answers. This round is about ${topic}.`,
      maxOutputTokens: 400,
    },
  });

  const questions = (response.text || '').split('\n').map((q) => q.trim()).filter(Boolean);
  return { questions: questions.slice(0, 5) };
});
