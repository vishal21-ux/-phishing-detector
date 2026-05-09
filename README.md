# 🛡 PhishGuard – AI Phishing & Scam Detector

AI-powered cybersecurity tool that detects phishing and scam messages using traditional ML models.

## 🔧 Tech Stack
- **Backend:** Python + Flask
- **ML Models:** Naive Bayes, SVM (LinearSVC), Random Forest
- **NLP:** TF-IDF Vectorizer + custom feature engineering
- **Frontend:** HTML + CSS + Vanilla JS

## 📁 Project Structure
```
phishing_detector/
├── app.py              # Flask web server
├── ml_model.py         # ML training + prediction logic
├── requirements.txt    # Python dependencies
├── templates/
│   └── index.html      # Frontend UI
└── static/
    ├── css/style.css   # Styling
    └── js/main.js      # Frontend logic
```

## 🚀 Setup & Run

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the app
```bash
python app.py
```

### 3. Open browser
Go to: **http://127.0.0.1:5000**

## ⚙️ How It Works

1. **Preprocessing** – Text is cleaned, URLs replaced with tokens, numbers normalized
2. **TF-IDF Vectorization** – Converts text into numerical feature matrix (bigrams, 3000 features)
3. **Feature Engineering** – Extracts cybersecurity-specific signals:
   - URL count
   - Urgency language detection
   - Money/prize bait detection
   - Threat/legal scare language
   - Excessive capitalization
   - Exclamation marks, phone numbers
4. **Three ML Models** vote independently:
   - **Naive Bayes** – Fast probabilistic model
   - **SVM** – Margin-based classifier
   - **Random Forest** – Ensemble of decision trees
5. **Majority Vote** – Final verdict from 3 models
6. **Risk Score** – 0-100 composite score from features + votes

## 📊 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Main web UI |
| `/analyze` | POST | Analyze a message |
| `/model-info` | GET | Model accuracy scores |
| `/train` | POST | Retrain models |

## 💡 Tips
- Press **Ctrl+Enter** to analyze quickly
- Use sample buttons to test phishing vs legit messages
- Risk Score above 50 = likely phishing
