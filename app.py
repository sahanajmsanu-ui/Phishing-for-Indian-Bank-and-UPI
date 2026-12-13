from flask import Flask, request, jsonify, send_from_directory
from urllib.parse import urlparse
import os

app = Flask(__name__)

@app.route("/")
def home():
    return send_from_directory(".", "index.html")

@app.route("/check", methods=["POST"])
def check_url():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    if not url:
        return jsonify({
            "status": "error",
            "message": "Please enter a URL."
        }), 400

    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        domain = parsed.hostname or ""

        if not domain or "." not in domain:
            raise ValueError()

        suspicious_words = [
            "login-verify",
            "account-update",
            "free-gift",
            "secure-bank"
        ]

        is_suspicious = any(
            word in url.lower() for word in suspicious_words
        )

        return jsonify({
            "status": "warning" if is_suspicious else "check",
            "domain": domain,
            "message": (
                "Suspicious URL pattern detected. Verify the website independently."
                if is_suspicious
                else "No listed suspicious pattern detected. This does not guarantee safety."
            )
        })

    except ValueError:
        return jsonify({
            "status": "error",
            "message": "Invalid URL."
        }), 400

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
