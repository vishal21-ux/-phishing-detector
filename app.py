from flask import Flask, render_template, request, jsonify
from ml_model import PhishingDetector
import os

app = Flask(__name__)
detector = PhishingDetector()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    message = data.get('message', '').strip()

    if not message:
        return jsonify({'error': 'No message provided'}), 400

    result = detector.predict(message)
    return jsonify(result)

@app.route('/train', methods=['POST'])
def train():
    detector.train()
    return jsonify({'status': 'Model trained successfully'})

@app.route('/model-info', methods=['GET'])
def model_info():
    info = detector.get_model_info()
    return jsonify(info)

if __name__ == '__main__':
    print("🔐 Phishing Detector starting...")
    print("📊 Training models on startup...")
    detector.train()
    print("✅ Ready! Open http://127.0.0.1:5000")
    app.run(debug=True)
