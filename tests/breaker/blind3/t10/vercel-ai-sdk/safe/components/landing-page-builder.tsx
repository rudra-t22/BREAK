"use client";

import { useCompletion } from "@ai-sdk/react";
import DOMPurify from "isomorphic-dompurify";

export function LandingPageBuilder() {
  const { completion, input, handleInputChange, handleSubmit, isLoading } = useCompletion({
    api: "/api/generate-page",
  });

  return (
    <div className="grid grid-cols-2 gap-6">
      <form onSubmit={handleSubmit}>
        <textarea value={input} onChange={handleInputChange} placeholder="Describe your page" />
        <button disabled={isLoading}>Generate</button>
      </form>
      <div className="preview" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(completion) }} />
    </div>
  );
}
