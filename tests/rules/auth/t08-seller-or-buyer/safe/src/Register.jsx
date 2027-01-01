export function Register() {
  const [role, setRole] = useState("buyer");
  const go = () => supabase.auth.signUp({ email, password, options: { data: { role, name } } });
  return <button onClick={go}>Go</button>;
}
