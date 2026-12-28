import os

from sqlalchemy import Column, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///./plants.db"))
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()


class Plant(Base):
    __tablename__ = "plants"
    id = Column(Integer, primary_key=True)
    name = Column(String)
    price_cents = Column(Integer)


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    plant_id = Column(Integer, ForeignKey("plants.id"))
    quantity = Column(Integer)
    status = Column(String, default="pending")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
