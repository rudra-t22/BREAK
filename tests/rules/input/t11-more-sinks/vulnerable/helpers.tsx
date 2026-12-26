// A simple helper is reported where it is used, any other helper where it is written.
const bold = (text: string) => {
  return { __html: `<b>${text}</b>` };
};
function link(text: string, url: string) {
  if (!url) return { __html: text };
  return null;
}
const clean = (text: string) => ({ __html: DOMPurify.sanitize(text) });

export function Comment({ text, url }: Props) {
  const markup = useMemo(() => ({ __html: marked(text) }), [text]);
  return (
    <div>
      <p dangerouslySetInnerHTML={bold(text)} />
      <p dangerouslySetInnerHTML={link(text, url)} />
      <p dangerouslySetInnerHTML={markup} />
      <p dangerouslySetInnerHTML={clean(text)} />
    </div>
  );
}
