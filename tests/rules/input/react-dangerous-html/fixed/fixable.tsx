export function Profile({ user, username }: { user: User; username: string }) {
  return (
    <section>
      <h1
        className={cn("name", user.age > 17 && "adult")}>{user.name}</h1>
      <p title="a > b">{username}</p>
    </section>
  );
}
