"use client";

import DOMPurify from "dompurify";
import { marked } from "marked";
import { useEffect, useMemo, useState } from "react";

export function PostBody({ body }: { body: string }) {
  const html = useMemo(() => {
    const raw = marked.parse(body) as string;
    return DOMPurify.sanitize(raw);
  }, [body]);
  return <div className="prose" dangerouslySetInnerHTML={{ __html: html }} />;
}

export function Preview({ body }: { body: string }) {
  const [preview, setPreview] = useState("");
  useEffect(() => {
    setPreview(DOMPurify.sanitize(marked.parse(body) as string));
  }, [body]);
  return <div className="prose" dangerouslySetInnerHTML={{ __html: preview }} />;
}

export function Bio({ bio }: { bio: string | null }) {
  const clean = bio ? DOMPurify.sanitize(bio) : "";
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
