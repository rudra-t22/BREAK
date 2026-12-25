const ICONS = {
  ok: '<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="4" /></svg>',
  error: '<svg viewBox="0 0 10 10"><path d="M1 1 L9 9 M9 1 L1 9" /></svg>',
};

export function StatusIcon({ ok }: { ok: boolean }) {
  return <span dangerouslySetInnerHTML={{ __html: ok ? ICONS.ok : ICONS.error }} />;
}
