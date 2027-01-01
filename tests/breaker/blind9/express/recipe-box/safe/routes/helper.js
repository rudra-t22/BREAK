const express = require("express");
const OpenAI = require("openai");
const { need_login } = require("../lib/guards");

const router = express.Router();
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

const tones = {
  friendly: "You are a cheerful kitchen helper. Keep answers short.",
  chef: "You are a precise head chef. Keep answers short.",
};

router.post("/substitute", need_login, async (req, res) => {
  const ingredient = String(req.body.ingredient || "").slice(0, 80);
  const tone = Object.hasOwn(tones, req.body.tone) ? tones[req.body.tone] : tones.friendly;
  const answer = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 250,
    messages: [
      { role: "system", content: `${tone} Suggest a swap for the ingredient the cook names.` },
      { role: "user", content: ingredient },
    ],
  });
  res.render("swap", { suggestion: answer.choices[0].message.content });
});

module.exports = router;
