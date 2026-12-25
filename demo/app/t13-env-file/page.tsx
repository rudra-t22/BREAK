import { configStatus } from "../../lib/t13/config";

// A server component, so the values themselves never reach the browser.
export default function ConfigPage() {
  return (
    <main>
      <h1>Server settings</h1>
      <ul>
        {configStatus(process.env).map(({ name, set }) => (
          <li key={name}>{name}: {set ? "set" : "missing"}</li>
        ))}
      </ul>
    </main>
  );
}
