export function Profile({ user, bio }: { user: User; bio: string }) {
  return (
    <section>
      <h1
        className={cn("name", user.age > 17 && "adult")}>{user.name}</h1>
      <p title="a > b">{bio}</p>
    </section>
  );
}
