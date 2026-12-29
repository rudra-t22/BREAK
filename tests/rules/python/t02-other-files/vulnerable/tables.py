class Recipe(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    cook_id: int = Field(foreign_key="user.id")
