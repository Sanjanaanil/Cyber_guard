from flask import Flask, jsonify, render_template
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

@app.route('/')
def home():
    return jsonify({"message": "Server is running!"})

@app.route('/test-register', methods=['POST'])
def test_register():
    return jsonify({"success": True, "message": "Test successful"})

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)