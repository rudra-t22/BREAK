type Props = { username: string; bio: string };

function cleanHtml(html: string) {
  return html.replace(/<script[^>]*>.*?<\/script>/gi, "");
}

export function BioCard({ username, bio }: Props) {
  return (
    <section>
      <h3>{username}</h3>
      <div dangerouslySetInnerHTML={{ __html: cleanHtml(bio) }} />
    </section>
  );
}
