// WordPress sends titles as HTML: "Don't panic" arrives as "Don&#8217;t panic".
const query = `query Post($slug: ID!) { post(id: $slug, idType: SLUG) { title } }`;

export default async function Page({ params }: { params: Promise<{ slug: string }> }) {
  const res = await fetch("https://blog.example.com/graphql", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables: await params }),
  });
  const { post } = (await res.json()).data;
  return <h1 dangerouslySetInnerHTML={{ __html: post.title }} />;
}
