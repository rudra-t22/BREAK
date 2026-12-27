import { themeScript } from "@/lib/theme-script";

const icons = { star: "<svg></svg>", moon: '<svg id="moon"></svg>' } as const;
const SCRIPT = "start()";
const bold = () => ({ __html: "<b>Hi</b>" });

export function Post({ post, players, text }: Props) {
  const [preview, setPreview] = useState("");
  useEffect(() => {
    setPreview(DOMPurify.sanitize(marked.parse(post.body) as string));
  }, [post.body]);
  let list = "";
  for (const player of players) list += `<li>${escapeHtml(player.name)}</li>`;
  const badge = `<b>${players.length}</b> (${(post.stars / 2).toFixed(1)})`;
  return (
    <div>
      <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      <p dangerouslySetInnerHTML={bold()} />
      <p dangerouslySetInnerHTML={{ __html: preview }} />
      <p dangerouslySetInnerHTML={{ __html: list }} />
      <p dangerouslySetInnerHTML={{ __html: badge }} />
      <p dangerouslySetInnerHTML={{ __html: icons[post.icon] }} />
      <p dangerouslySetInnerHTML={{ __html: post.draft ? "<i>Draft</i>" : "" }} />
      <p dangerouslySetInnerHTML={{ __html: `<b>${escapeHtml(post.author)}</b>, ${Number(post.year)}` }} />
      <p dangerouslySetInnerHTML={{ __html: katex.renderToString(post.formula, { throwOnError: false }) }} />
      <iframe srcDoc={text} sandbox="" />
      <iframe srcDoc={DOMPurify.sanitize(text)} />
      <Script id="start">{SCRIPT}</Script>
      <Script id="data">{`window.post = ${JSON.stringify(post).replace(/</g, "\\u003c")};`}</Script>
      <Markdown rehypePlugins={[rehypeRaw, [rehypeSanitize, schema]]}>{text}</Markdown>
      <a href={`https://example.com/${post.website}`}>Website</a>
      <a href={safeUrl(post.website)}>Website</a>
      <a href={post.url}>Read more</a>
    </div>
  );
}

export function LoginForm() {
  const next = useSearchParams().get("next");
  async function submit() {
    if (!next || !next.startsWith("/")) return;
    window.location.href = next;
  }
  function pay(session: { url: string }) {
    window.location.href = session.url;
    window.location.assign(next?.startsWith("/") ? next : "/dashboard");
  }
  return <form action={submit} onReset={pay} />;
}

export async function GET(request: NextRequest) {
  const name = request.nextUrl.searchParams.get("name");
  const html = `<h1>Hello ${escapeHtml(name)}</h1>`;
  if (!name) return new Response("<h1>Hello</h1>", { headers: { "Content-Type": "text/html" } });
  return new Response(html, { headers: { "Content-Type": "text/html" } });
}
