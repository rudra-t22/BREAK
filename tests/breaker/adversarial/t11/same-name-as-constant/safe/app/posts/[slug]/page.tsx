const title = "All <em>posts</em>";

export const metadata = { title: "All posts" };

export default function Page() {
  return <h1 dangerouslySetInnerHTML={{ __html: title }} />;
}
