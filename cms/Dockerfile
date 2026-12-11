FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r -g 10001 appuser && useradd -r -u 10001 -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py seed_pages.json ./
# 3サイトの公開領域（名前付きボリューム site_content の置き場所。最初の起動でこの所有者が引き継がれる）
RUN mkdir -p /srv/sites && chown appuser:appuser /srv/sites

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
