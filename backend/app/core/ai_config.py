import os


# Ollama runs on the Windows host, outside the Docker API container.
OLLAMA_BASE_URL = os.getenv(
    "OLLAMA_BASE_URL",
    "http://host.docker.internal:11434",
).rstrip("/")

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "qwen3:0.6b",
)

AI_ENABLED = os.getenv("AI_ENABLED", "true").lower() == "true"

AI_REQUEST_TIMEOUT = int(
    os.getenv("AI_REQUEST_TIMEOUT", "120")
)