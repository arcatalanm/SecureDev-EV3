import time
from flask import Flask, request, Response, g
from markupsafe import escape
from prometheus_client import Counter, Histogram
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST

app = Flask(__name__)

# METRICAS DE PROMETHEUS

REQUESTS = Counter(
    'securedev_http_requests_total',
    'Total de solicitudes HTTP',
    ['method', 'status']
)

LATENCY = Histogram(
    'securedev_request_duration_seconds',
    'Tiempo de respuesta HTTP'
)

SUSPICIOUS = Counter(
    'securedev_suspicious_requests_total',
    'Entradas con contenido HTML potencialmente sospechoso'
)

SUSPICIOUS.inc(0)


@app.before_request
def start_timer():
    g.start_time = time.perf_counter()


@app.route('/')
def index():
    user_input = request.args.get('input', '')

    # Registro de entradas potencialmente sospechosas
    if '<' in user_input or '>' in user_input:
        SUSPICIOUS.inc()
        app.logger.warning(
            'SECURITY: Entrada HTML detectada y escapada'
        )

    safe_input = escape(user_input)

    return f'<h1>{safe_input}</h1>'


@app.route('/metrics')
def metrics():
    return Response(
        generate_latest(),
        mimetype=CONTENT_TYPE_LATEST
    )


@app.after_request
def security_headers(response):

    # Registro de metricas HTTP
    if request.path != '/metrics':
        REQUESTS.labels(
            method=request.method,
            status=str(response.status_code)
        ).inc()

        LATENCY.observe(
            time.perf_counter() - g.start_time
        )

    # Cabeceras de seguridad
    response.headers['Content-Security-Policy'] = (
        "default-src 'none'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'none'"
    )

    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'

    response.headers['Cross-Origin-Embedder-Policy'] = 'require-corp'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'

    response.headers['Permissions-Policy'] = (
        'camera=(), microphone=(), geolocation=()'
    )

    response.headers['Cache-Control'] = (
        'no-cache, no-store, must-revalidate, private'
    )

    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'

    return response


if __name__ == '__main__':
    app.run()
