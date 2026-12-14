FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY vulnerable_xss_flask.py .
COPY test_app.py .

USER 10001:10001

EXPOSE 5000

CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "--ident=SecureDev", "vulnerable_xss_flask:app"]
