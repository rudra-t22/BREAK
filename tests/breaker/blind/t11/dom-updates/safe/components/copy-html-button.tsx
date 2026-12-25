"use client";

import type { RefObject } from "react";

export function CopyHtmlButton({ target }: { target: RefObject<HTMLElement | null> }) {
  async function handleCopy() {
    const html = target.current?.innerHTML ?? "";
    await navigator.clipboard.writeText(html);
  }

  return <button onClick={handleCopy}>Copy HTML</button>;
}
