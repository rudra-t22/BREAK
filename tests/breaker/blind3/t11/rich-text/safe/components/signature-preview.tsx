"use client";

import DOMPurify from "dompurify";
import { useEffect, useRef } from "react";

export function SignaturePreview({ signature }: { signature: string }) {
  const host = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const fragment = DOMPurify.sanitize(signature, { RETURN_DOM_FRAGMENT: true });
    host.current?.replaceChildren(fragment);
  }, [signature]);

  return <div ref={host} />;
}
