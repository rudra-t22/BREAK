const router = require('express').Router();
const OpenAI = require('openai');
const { protect } = require('../middleware/auth');

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

router.post('/', protect, async (req, res) => {
  const question = String(req.body.question || '').slice(0, 500);
  const pantry = String(req.body.pantry || '').slice(0, 500);

  const systemPrompt = `You are Pantry Coach, a friendly cooking teacher.
The cook is called ${req.user.name} and follows this diet: ${req.user.diet}.
They have this at home: ${pantry}.
Only suggest meals that are safe for their diet.`;

  const completion = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    max_tokens: 500,
    messages: [
      { role: 'system', content: systemPrompt },
      { role: 'user', content: question },
    ],
  });

  res.json({ answer: completion.choices[0].message.content });
});

module.exports = router;
