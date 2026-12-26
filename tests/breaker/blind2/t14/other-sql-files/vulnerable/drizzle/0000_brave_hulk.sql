CREATE TABLE "teams" (
	"id" serial PRIMARY KEY NOT NULL,
	"name" text NOT NULL
);
--> statement-breakpoint
ALTER TABLE "teams" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "teamInvites" (
	"id" serial PRIMARY KEY NOT NULL,
	"teamId" integer NOT NULL,
	"email" text NOT NULL
);
--> statement-breakpoint
ALTER TABLE "teamInvites" ADD CONSTRAINT "teamInvites_teamId_teams_id_fk" FOREIGN KEY ("teamId") REFERENCES "public"."teams"("id");
