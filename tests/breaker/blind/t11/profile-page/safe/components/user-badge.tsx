type Props = { username: string; isPro: boolean };

export function UserBadge({ username, isPro }: Props) {
  return (
    <span className="badge">
      <strong>{username}</strong>
      {isPro && " PRO"}
    </span>
  );
}
