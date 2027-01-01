import { joinLibrary, signIn } from '../actions/accounts.js';

export default function Join() {
  return (
    <>
      <form action={joinLibrary}>
        <input name="display_name" placeholder="Name" required />
        <input name="email" type="email" required />
        <input name="password" type="password" minLength={10} required />
        <button>Join</button>
      </form>
      <form action={signIn}>
        <input name="email" type="email" required />
        <input name="password" type="password" required />
        <button>Sign in</button>
      </form>
    </>
  );
}
