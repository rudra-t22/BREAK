from sqlmodel import Session, SQLModel, create_engine

engine = create_engine("sqlite:///data.sqlite3")


def init_db():
    SQLModel.metadata.create_all(engine)


def db_session():
    with Session(engine) as session:
        yield session
