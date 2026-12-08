FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY create_db.py .
COPY secure_flask_app.py .
COPY test_security.py .

RUN mkdir -p /data && chown 10001:10001 /data

ENV DATABASE_PATH=/data/securedev.db
ENV PYTHONDONTWRITEBYTECODE=1

USER 10001:10001

EXPOSE 5000

CMD ["sh", "-c", "python create_db.py && exec waitress-serve --host=0.0.0.0 --port=5000 --ident=SecureDev secure_flask_app:app"]
