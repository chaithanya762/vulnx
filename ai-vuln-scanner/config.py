import os
from dotenv import load_dotenv

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
DATABASE_NAME  = "scanner.db"
SECRET_KEY     = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")
DEBUG          = False
