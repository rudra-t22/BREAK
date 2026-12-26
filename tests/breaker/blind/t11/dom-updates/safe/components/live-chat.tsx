"use client";

import { useEffect, useRef } from "react";
import { createClient } from "@/lib/supabase/client";

type Message = { username: string; text: string };

export function LiveChat({ room }: { room: string }) {
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel(room)
      .on("broadcast", { event: "message" }, ({ payload }) => {
        const message = payload as Message;
        const line = document.createElement("p");
        line.textContent = `${message.username}: ${message.text}`;
        listRef.current?.appendChild(line);
      })
      .subscribe();
    return () => {
      supabase.removeChannel(channel);
    };
  }, [room]);

  return <div ref={listRef} />;
}
