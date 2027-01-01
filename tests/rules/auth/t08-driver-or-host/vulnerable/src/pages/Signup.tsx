export function Signup() {
  const [role, setRole] = useState<"driver" | "host">("driver");
  async function onSubmit(form: FormData) {
    await supabase.auth.signUp({ email: String(form.get("email")), password: String(form.get("password")), options: { data: { role } } });
  }
  return <form action={onSubmit}><button>Create account</button></form>;
}
