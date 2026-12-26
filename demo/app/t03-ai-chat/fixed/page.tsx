"use client";

import { ChatBox } from "../../../lib/t03/chat-box";
import { askOurServer } from "../../../lib/t03/ask-our-server";

// Fixed by hand: the browser asks our own server, and only the server knows the key.
export default function FixedAiChatPage() {
  return <ChatBox ask={askOurServer} />;
}
