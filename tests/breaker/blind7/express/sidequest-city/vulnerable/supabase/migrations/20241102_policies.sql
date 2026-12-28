alter table public.quests enable row level security;
alter table public.quest_answers enable row level security;
alter table public.completions enable row level security;
alter table public.team_notes enable row level security;
alter table public.rewards enable row level security;
alter table public.reward_claims enable row level security;

-- The catalogue is public
create policy "anyone can browse quests" on public.quests for select using (true);
create policy "anyone can browse rewards" on public.rewards for select using (true);

create policy "players see their completions" on public.completions
  for select to authenticated using (player_id = auth.uid());

create policy "players see their claims" on public.reward_claims
  for select to authenticated using (player_id = auth.uid());

create policy "notes access" on public.team_notes for all using (true) with check (true);

-- quest_answers has no policy: only the server reads it
