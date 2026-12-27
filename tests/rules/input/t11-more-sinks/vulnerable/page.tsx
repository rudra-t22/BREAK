import { banner } from "@/lib/banner";

const markup = (text: string) => ({ __html: text });
const ICONS = { star: "<svg></svg>" };

export function Profile({ user, comment, banner }: Props) {
  const [preview, setPreview] = useState("");
  const about = { __html: user.about };
  let body = "";
  body += `<li>${comment}</li>`;
  return (
    <div>
      <p dangerouslySetInnerHTML={markup(comment)} />
      <p dangerouslySetInnerHTML={about} />
      <p
        className="bio"
        dangerouslySetInnerHTML={signature(user)}
      />
      <p dangerouslySetInnerHTML={{ __html: `<b>${escapeHtml(user.name)}</b> ${user.bio}` }} />
      <p dangerouslySetInnerHTML={{ __html: user.vip ? ICONS.star : user.icon }} />
      <p dangerouslySetInnerHTML={{ __html: preview }} onClick={() => setPreview(comment)} />
      <p dangerouslySetInnerHTML={{ __html: body }} />
      <p dangerouslySetInnerHTML={{ __html: banner }} />
      <iframe title="mail" srcDoc={comment} />
      <iframe srcDoc={comment} sandbox="allow-scripts allow-same-origin" />
      <Script id="track">{`track("${user.name}")`}</Script>
      <script>{comment}</script>
      <Markdown rehypePlugins={[rehypeRaw]}>{comment}</Markdown>
      <Markdown rehypePlugins={[rehypeSanitize, rehypeRaw]}>{comment}</Markdown>
      <a href={user.website}>Website</a>
    </div>
  );
}

function signature(user: User) {
  return { __html: user.signature };
}

export function LoginForm() {
  const next = useSearchParams().get("next");
  async function submit() {
    window.location.href = next ?? "/dashboard";
  }
  return <form action={submit} />;
}

export async function GET(request: NextRequest) {
  const name = request.nextUrl.searchParams.get("name");
  const html = `<h1>Hello ${name}</h1>`;
  return new NextResponse(html, { headers: { "Content-Type": "text/html" } });
}
