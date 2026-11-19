
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install the pinned dependencies.
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

# Copy only application files and database migrations.
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./alembic.ini
COPY create_admin.py ./create_admin.py

# Run the application as a non-root user.
RUN addgroup --system seer \
    && adduser --system --ingroup seer seer

USER seer

EXPOSE 8000

# Keep one worker because scheduled detection is currently in-process.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
