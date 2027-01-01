export async function up(knex) {
  await knex.schema.createTable("neighbours", (t) => {
    t.increments("id");
    t.string("email").notNullable().unique();
    t.string("pw_hash").notNullable();
    t.string("street_name");
    t.boolean("is_steward").notNullable().defaultTo(false);
    t.integer("balance_cents").notNullable().defaultTo(0);
  });
  await knex.schema.createTable("tools", (t) => {
    t.increments("id");
    t.string("label").notNullable();
    t.integer("daily_fee_cents").notNullable();
    t.integer("deposit_cents").notNullable();
    t.boolean("available").notNullable().defaultTo(true);
  });
  await knex.schema.createTable("loans", (t) => {
    t.increments("id");
    t.integer("tool_id").references("tools.id");
    t.integer("neighbour_id").references("neighbours.id");
    t.integer("days").notNullable();
    t.integer("charged_cents").notNullable();
    t.string("pickup_note");
    t.timestamp("returned_at");
    t.timestamp("created_at").defaultTo(knex.fn.now());
  });
}

export async function down(knex) {
  await knex.schema.dropTable("loans");
  await knex.schema.dropTable("tools");
  await knex.schema.dropTable("neighbours");
}
