export function Profile({ user, username }: { user: User; username: string }) {
  return (
    <section>
      <h1
        className={cn("name", user.age > 17 && "adult")}
        dangerouslySetInnerHTML={{ __html: user.name }}
      />
      <p dangerouslySetInnerHTML={{ __html: username }} title="a > b"></p>
    </section>
  );
}
