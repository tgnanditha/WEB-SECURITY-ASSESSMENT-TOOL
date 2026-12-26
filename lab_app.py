
from flask import Flask, jsonify, make_response

app = Flask(__name__)


# ==========================================
# SECURITY HEADERS
# ==========================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'"
    )

    return response


# ==========================================
# ROUTE 1: HOME PAGE
# ==========================================

@app.route("/")
def home():

    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Security Testing Lab</title>
    </head>

    <body>
        <h1>Welcome to Security Testing Lab</h1>

        <p>Local Web Security Assessment Application</p>

        <h3>Available Testing Endpoints</h3>

        <ul>
            <li><a href="/health">Application Health</a></li>
            <li><a href="/public/">Public Resources</a></li>
            <li><a href="/cookie-test">Cookie Testing</a></li>
        </ul>

    </body>
    </html>
    """


# ==========================================
# ROUTE 2: HEALTH CHECK
# ==========================================

@app.route("/health")
def health():

    return jsonify({
        "status": "running",
        "application": "Security Testing Lab"
    })


# ==========================================
# ROUTE 3: PUBLIC RESOURCE PAGE
# ==========================================

@app.route("/public/")
def public_resources():

    return """
    <html>
    <head>
        <title>Public Resources</title>
    </head>

    <body>
        <h2>Public Resources</h2>

        <ul>
            <li>sample.txt</li>
            <li>documentation.pdf</li>
            <li>guide.html</li>
        </ul>

    </body>
    </html>
    """


# ==========================================
# ROUTE 4: COOKIE SECURITY TEST
# ==========================================

@app.route("/cookie-test")
def cookie_test():

    response = make_response(
        "Cookie security testing endpoint"
    )

    # Deliberately insecure test cookie.
    # Used only to verify scanner detection.

    response.set_cookie(
        "lab_session",
        "sample_value",
        httponly=True,
        secure=True,
        samesite="Lax"
    )

    return response


# ==========================================
# START APPLICATION
# ==========================================

if __name__ == "__main__":

    print("=" * 45)
    print("SECURITY TESTING LAB IS STARTING")
    print("=" * 45)

    print("Open http://127.0.0.1:5055")

    app.run(
        host="127.0.0.1",
        port=5055,
        debug=False
    )
