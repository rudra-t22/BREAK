"use client";

type Template = { name: string; html: string };

export function EmailPreview({ template }: { template: Template }) {
  return (
    <section>
      <h3>{template.name}</h3>
      <iframe title="Preview" sandbox="" srcDoc={template.html} />
    </section>
  );
}
