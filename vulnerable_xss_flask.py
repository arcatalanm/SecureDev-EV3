from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

@app.route('/')
def index():
    user_input = request.args.get('input', '')
    safe_input = escape(user_input)

    return f'<h1>{safe_input}</h1>'


@app.after_request
def security_headers(response):

    # Proteccion contra XSS
    response.headers['Content-Security-Policy'] = (
        "default-src 'none'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'none'"
    )

    # Protecciones HTTP
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'

    # Protecciones Cross-Origin
    response.headers['Cross-Origin-Embedder-Policy'] = 'require-corp'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'

    # Restriccion de permisos del navegador
    response.headers['Permissions-Policy'] = (
        'camera=(), microphone=(), geolocation=()'
    )

    # Proteccion de contenido almacenado en cache
    response.headers['Cache-Control'] = (
        'no-cache, no-store, must-revalidate, private'
    )
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'

    return response


if __name__ == "__main__":
    app.run()
