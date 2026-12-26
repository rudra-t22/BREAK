"use client";

import { ChatBox } from "../../lib/t03/chat-box";
import { askOpenAI } from "../../lib/t03/openai";

// The bug: this runs in the browser, so the key has to be in the browser too.
export default function AiChatPage() {
  return <ChatBox ask={(question) => askOpenAI(question, process.env.NEXT_PUBLIC_OPENAI_API_KEY)} />;
}
