from flask import Flask, jsonify, render_template, request

import passgen

app = Flask(__name__)


@app.after_request
def no_store(resp):
    """Never let browsers or proxies cache passwords."""
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/")
def index():
    import math
    n = len(passgen.WORDS)
    return render_template("index.html", wordcount=n, bits6=round(6 * math.log2(n)))


@app.post("/api/generate")
def generate():
    b = request.get_json(silent=True) or {}
    try:
        count = max(1, min(int(b.get("count", 1)), 10))
        out = []
        for _ in range(count):
            if b.get("mode") == "passphrase":
                pw, bits = passgen.generate_passphrase(
                    int(b.get("words", 5)), b.get("separator", "-")[:1] or "-",
                    bool(b.get("capitalize")), bool(b.get("number")))
            else:
                pw, bits = passgen.generate_password(
                    int(b.get("length", 16)), bool(b.get("lower", True)), bool(b.get("upper", True)),
                    bool(b.get("digits", True)), bool(b.get("symbols", True)), bool(b.get("ambiguous")))
            label, score = passgen.rating(bits)
            out.append({"password": pw, "entropy": round(bits, 1), "rating": label, "score": score,
                        "crack_time": passgen.crack_time(bits)})
        return jsonify(results=out)
    except (ValueError, TypeError) as e:
        return jsonify(error=str(e)), 400


@app.post("/api/check")
def check():
    b = request.get_json(silent=True) or {}
    try:
        return jsonify(passgen.analyze(str(b.get("password", ""))))
    except ValueError as e:
        return jsonify(error=str(e)), 400


if __name__ == "__main__":
    app.run(debug=False, port=5001)
