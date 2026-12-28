import express from "express";
import { GoogleGenAI } from "@google/genai";
import { initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore } from "firebase-admin/firestore";

initializeApp();
const app = express();
app.use(express.json());
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

app.post("/api/summarize", async (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "");
  if (!token) return res.status(401).end();
  const { uid } = await getAuth().verifyIdToken(token);

  const board = getFirestore().collection("boards").doc(uid);
  const [snapshot, ideas] = await Promise.all([board.get(), board.collection("ideas").limit(200).get()]);
  const response = await ai.models.generateContent({
    model: "gemini-2.5-flash",
    contents: [
      `Board owner's notes: ${snapshot.data()?.instructions ?? ""}`,
      ...ideas.docs.map((d) => d.data().text),
    ].join("\n"),
    config: { systemInstruction: "You organise brainstorming boards. Group similar ideas." },
  });
  res.json({ summary: response.text });
});

app.listen(3000);
