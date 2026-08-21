from sqlalchemy import create_engine
from sqlalchemy.orm import scoped_session, sessionmaker, declarative_base
from config import Config
import os

engine = create_engine(Config.SQLALCHEMY_DATABASE_URI, connect_args={"check_same_thread": False})
db_session = scoped_session(sessionmaker(autocommit=False, autoflush=False, bind=engine))

Base = declarative_base()
Base.query = db_session.query_property()

def init_db():
    # Import models here to register them on the Base object
    import app.models
    # Ensure data directory exists
    os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)
    Base.metadata.create_all(bind=engine)

def get_db_session():
    return db_session
