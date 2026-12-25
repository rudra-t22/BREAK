"use client";

import { useState } from "react";
import { Chat } from "./chat";

// A new React key makes the chat start again with empty state.
export function ChatShell() {
  const [sessionKey, setSessionKey] = useState(0);
  return (
    <>
      <button onClick={() => setSessionKey(Math.random())}>New chat</button>
      <Chat key={sessionKey} />
    </>
  );
}
