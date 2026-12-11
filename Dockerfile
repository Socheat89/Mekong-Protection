FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY bot/ ./bot/
COPY guardian/ ./guardian/
COPY pyproject.toml .

RUN mkdir -p /app/data

EXPOSE 8080

CMD ["python", "-m", "bot.render_server"]
