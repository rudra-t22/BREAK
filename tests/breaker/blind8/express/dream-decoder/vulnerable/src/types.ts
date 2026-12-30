export type Bindings = {
  DB: D1Database;
  OPENAI_API_KEY: string;
  MODEL: string;
};

export type Sleeper = { id: string; nickname: string; readings_left: number };

export type Dream = {
  id: string;
  sleeper_id: string;
  body: string;
  reading: string | null;
  shared: number;
};

export type AppEnv = { Bindings: Bindings; Variables: { sleeper: Sleeper } };
