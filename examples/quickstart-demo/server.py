import os
from flask import Flask, jsonify, request

app = Flask(__name__)

# Intentional finding for zt-verify scan (hardcoded secret)
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE_HARDCODED_KEY"

ORDERS = {
    "101": {"id": "101", "owner": "tenant-a", "amount": 420.00},
    "102": {"id": "102", "owner": "tenant-b", "amount": 9850.00},
}

@app.route("/health")
def health():
    return jsonify({"status": "ok"})

# Intentional finding for zt-verify score --protected /admin (unauthenticated admin)
@app.route("/admin")
def admin():
    return jsonify({"debug": True, "env": dict(os.environ)})

# Intentional finding for zt-verify probe (BOLA/IDOR: ignores caller tenant token)
@app.route("/orders/<order_id>")
def get_order(order_id):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "missing bearer token"}), 401
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "not found"}), 404
    return jsonify(order)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
