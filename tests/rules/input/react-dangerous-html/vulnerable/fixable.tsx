export function Profile({ user, bio }: { user: User; bio: string }) {
  return (
    <section>
      <h1
        className={cn("name", user.age > 17 && "adult")}
        dangerouslySetInnerHTML={{ __html: user.name }}
      />
      <p dangerouslySetInnerHTML={{ __html: bio }} title="a > b"></p>
    </section>
  );
}
