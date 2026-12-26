export default function Home() {
  return (
    <main>
      <h1>BREAK demo</h1>
      <p>This app is vulnerable on purpose. Never deploy it.</p>
      <ul>
        <li><a href="/t03-ai-chat">AI chat (threat 3)</a>, <a href="/t03-ai-chat/fixed">fixed by hand</a></li>
        <li><a href="/t09-login-code">Login codes (threat 9)</a></li>
        <li><a href="/t14-notes">Public database (threat 14)</a></li>
        <li><a href="/t13-env-file">Committed .env (threat 13)</a></li>
        <li><a href="/t11-profile">Profile (threat 11)</a></li>
      </ul>
    </main>
  );
}
