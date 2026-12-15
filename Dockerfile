FROM python:3.11-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends lua5.1 && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 botuser
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chown -R botuser:botuser /app
USER botuser

CMD ["python", "bot.py"]
