"use client";

import { useEffect, useRef } from "react";

export function SignaturePreview({ signature }: { signature: string }) {
  const host = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!host.current) return;
    const fragment = document.createRange().createContextualFragment(signature);
    host.current.replaceChildren(fragment);
  }, [signature]);

  return <div ref={host} />;
}
