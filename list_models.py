import os

import httpx
from dotenv import load_dotenv

load_dotenv()

response = httpx.get(
    "https://api.groq.com/openai/v1/models",
    headers={"Authorization": f"Bearer {os.getenv('GROQ_API_KEY')}"},
    timeout=15,
)
response.raise_for_status()

for model in sorted(m["id"] for m in response.json()["data"]):
    print(model)