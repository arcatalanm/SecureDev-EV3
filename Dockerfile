FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY vulnerable_xss_flask.py .
COPY test_app.py .

EXPOSE 5000

CMD ["flask", "--app", "vulnerable_xss_flask", "run", "--host=0.0.0.0", "--port=5000"]
