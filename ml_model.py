import re
import pickle
import os
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from sklearn.pipeline import Pipeline
import nltk
from nltk.corpus import stopwords

# Download NLTK data if not present
for resource in ['stopwords', 'punkt', 'punkt_tab']:
    try:
        nltk.data.find(f'tokenizers/{resource}' if 'punkt' in resource else f'corpora/{resource}')
    except LookupError:
        nltk.download(resource, quiet=True)

# ─── Sample Training Dataset ────────────────────────────────────────────────
PHISHING_MESSAGES = [
    "Congratulations! You've won $1,000,000. Click here to claim your prize now!",
    "URGENT: Your bank account has been suspended. Verify your identity immediately at http://fake-bank.com",
    "Dear user, your PayPal account will be closed. Update your info here: http://paypal-secure-login.xyz",
    "You have a pending package delivery. Confirm your address and pay $2.99: http://track-pkg.info",
    "WARNING: Suspicious login detected on your account. Reset password NOW: http://secure-reset.net",
    "FREE iPhone 15! You are selected. Claim within 24 hours: http://free-iphone-offer.com",
    "Your Netflix subscription expired. Update payment to continue: http://netflix-billing-update.com",
    "IRS TAX REFUND: You are owed $3,240. Provide SSN to receive: http://irs-refund.net",
    "Your Amazon order is on hold. Verify payment info: http://amazon-order-verify.xyz",
    "Lucky winner! Enter your credit card to receive $500 gift card: http://giftcard-winner.com",
    "ALERT: Unauthorized transaction on your account. Confirm now or lose access: http://bank-alert.co",
    "You've been selected for a government grant of $8,500. Apply here: http://gov-grant-apply.net",
    "Claim your inheritance of $4,000,000 from a deceased relative. Contact us now!",
    "Your computer is infected with viruses! Call 1-800-FAKE-SUPPORT immediately!",
    "Exclusive offer: Earn $500/day working from home. Register now: http://easy-money.biz",
    "Security breach detected! Your password was leaked. Reset via: http://account-protect.xyz",
    "Dear customer, you owe an outstanding balance. Pay within 48 hours to avoid legal action.",
    "You have been pre-approved for a $50,000 loan with no credit check! Apply now!",
    "Your social security number has been suspended. Call +1-888-000-FAKE to reactivate.",
    "Verify your identity to receive your COVID-19 stimulus check of $1,400: http://stimulus-claim.net",
    "LAST CHANCE: Your email account will be deactivated. Confirm login: http://email-verify.xyz",
    "Click here to receive your exclusive reward of $200 Amazon gift card!",
    "Your Microsoft account is at risk. Immediate action required: http://ms-secure-login.net",
    "Congratulations! You are our 1,000,000th visitor. Claim your prize: http://winner.xyz",
    "Final notice: Pay your overdue bill or face immediate service suspension.",
    "Urgent: We detected unusual activity. Secure your account: http://account-secure.biz",
    "You qualify for a free credit card with 0% APR. Apply now: http://creditcard-offer.xyz",
    "Your DHL package could not be delivered. Reschedule here: http://dhl-delivery-now.com",
    "Transfer $200 to unlock your lottery winnings of $500,000!",
    "IMPORTANT: Update your information to keep your Google account active!",
]

LEGITIMATE_MESSAGES = [
    "Hi John, can we schedule a meeting tomorrow at 10am to discuss the project?",
    "Your order #12345 has been shipped. Expected delivery: Monday, Nov 20.",
    "Reminder: Your dentist appointment is on Friday at 3:00 PM.",
    "Hey! Are you free this weekend? We're planning a barbecue.",
    "Please find attached the quarterly report for your review.",
    "Thank you for your purchase. Your receipt is attached.",
    "Team standup call at 9 AM tomorrow. Join via the usual link.",
    "Happy birthday! Hope you have a wonderful day.",
    "The library book you reserved is now available for pickup.",
    "Your flight to New York departs at 6:45 AM from Gate B12.",
    "Hi, I'm following up on the email I sent last week regarding the proposal.",
    "Your subscription has been renewed. Next billing date: December 1st.",
    "Grocery list: milk, eggs, bread, butter, and some fruits.",
    "The meeting has been rescheduled to 3 PM on Thursday.",
    "Can you review the attached document and provide your feedback?",
    "Thanks for attending the conference. Here are the slides from today's session.",
    "Your tax return has been filed successfully. Reference number: TX123456.",
    "Just a reminder that the office will be closed on Monday for the holiday.",
    "Your password was successfully changed. If this wasn't you, contact support.",
    "We've received your support ticket #789. Our team will respond within 24 hours.",
    "New comment on your post: 'Great article! Really insightful.'",
    "Your monthly bank statement is now available in your online banking portal.",
    "Lunch tomorrow? There's a new Italian place that opened near the office.",
    "The project deadline has been extended to next Friday. Please update your tasks.",
    "Your package has been delivered to your front door at 2:15 PM.",
    "Congratulations on completing the online course! Your certificate is attached.",
    "We've updated our privacy policy. Review the changes at our official website.",
    "Your job application has been received. We'll be in touch within 5 business days.",
    "Hi, this is a reminder for your car service appointment on Wednesday at 11 AM.",
    "Great news! Your loan application has been approved after our standard review process.",
]


class PhishingDetector:
    def __init__(self):
        self.models = {}
        self.vectorizer = None
        self.model_scores = {}
        self.is_trained = False
        self.feature_names = []

    def preprocess(self, text):
        """Clean and preprocess text."""
        text = text.lower()
        text = re.sub(r'http\S+|www\S+', ' URL ', text)  # Replace URLs
        text = re.sub(r'\d+', ' NUM ', text)              # Replace numbers
        text = re.sub(r'[^a-zA-Z\s]', ' ', text)         # Remove special chars
        text = re.sub(r'\s+', ' ', text).strip()          # Remove extra spaces
        return text

    def extract_features(self, text):
        """Extract handcrafted cybersecurity features."""
        features = {}
        features['url_count'] = len(re.findall(r'http\S+|www\S+', text, re.IGNORECASE))
        features['has_urgency'] = int(bool(re.search(
            r'\b(urgent|immediate|now|asap|limited|expire|warning|alert|suspended|verify|confirm)\b',
            text, re.IGNORECASE)))
        features['has_money'] = int(bool(re.search(
            r'\$[\d,]+|[\d,]+ dollars|free money|prize|lottery|winner|reward|gift card|refund',
            text, re.IGNORECASE)))
        features['has_threat'] = int(bool(re.search(
            r'\b(suspend|terminated|locked|blocked|illegal|legal action|arrest|lawsuit)\b',
            text, re.IGNORECASE)))
        features['exclamation_count'] = text.count('!')
        features['caps_ratio'] = sum(1 for c in text if c.isupper()) / max(len(text), 1)
        features['has_phone'] = int(bool(re.search(r'\+?[\d\-\(\) ]{10,}', text)))
        features['word_count'] = len(text.split())
        features['has_account_words'] = int(bool(re.search(
            r'\b(account|password|ssn|credit card|bank|login|verify|identity)\b',
            text, re.IGNORECASE)))
        return features

    def build_dataset(self):
        """Build training dataset with labels."""
        texts = PHISHING_MESSAGES + LEGITIMATE_MESSAGES
        labels = [1] * len(PHISHING_MESSAGES) + [0] * len(LEGITIMATE_MESSAGES)
        return texts, labels

    def train(self):
        """Train all ML models."""
        texts, labels = self.build_dataset()
        preprocessed = [self.preprocess(t) for t in texts]

        X_train, X_test, y_train, y_test = train_test_split(
            preprocessed, labels, test_size=0.2, random_state=42, stratify=labels
        )

        self.vectorizer = TfidfVectorizer(
            max_features=3000,
            ngram_range=(1, 2),
            sublinear_tf=True
        )

        X_train_vec = self.vectorizer.fit_transform(X_train)
        X_test_vec = self.vectorizer.transform(X_test)

        model_classes = {
            'Naive Bayes': MultinomialNB(alpha=0.1),
            'SVM': LinearSVC(C=1.0, max_iter=2000),
            'Random Forest': RandomForestClassifier(n_estimators=100, random_state=42)
        }

        for name, clf in model_classes.items():
            clf.fit(X_train_vec, y_train)
            y_pred = clf.predict(X_test_vec)
            acc = accuracy_score(y_test, y_pred)
            self.models[name] = clf
            self.model_scores[name] = round(acc * 100, 2)

        self.is_trained = True
        print("✅ All models trained!")
        for name, score in self.model_scores.items():
            print(f"   {name}: {score}% accuracy")

    def predict(self, message):
        """Run prediction using all models and return ensemble result."""
        if not self.is_trained:
            self.train()

        preprocessed = self.preprocess(message)
        vec = self.vectorizer.transform([preprocessed])

        results = {}
        votes = []

        for name, model in self.models.items():
            pred = model.predict(vec)[0]
            votes.append(pred)

            # Get probability if available
            if hasattr(model, 'predict_proba'):
                proba = model.predict_proba(vec)[0]
                confidence = round(float(max(proba)) * 100, 1)
            else:
                # For SVM use decision function
                decision = model.decision_function(vec)[0]
                confidence = round(min(abs(float(decision)) * 20 + 50, 99), 1)

            results[name] = {
                'prediction': 'Phishing/Scam' if pred == 1 else 'Legitimate',
                'label': int(pred),
                'confidence': confidence
            }

        # Majority vote
        final_label = 1 if sum(votes) >= 2 else 0
        final_verdict = 'Phishing/Scam' if final_label == 1 else 'Legitimate'

        # Extract features for display
        features = self.extract_features(message)
        risk_score = self._calculate_risk_score(features, votes)

        return {
            'verdict': final_verdict,
            'is_phishing': bool(final_label),
            'risk_score': risk_score,
            'model_results': results,
            'features': features,
            'message_length': len(message)
        }

    def _calculate_risk_score(self, features, votes):
        """Calculate an overall risk score 0-100."""
        score = 0
        score += features['url_count'] * 15
        score += features['has_urgency'] * 20
        score += features['has_money'] * 20
        score += features['has_threat'] * 20
        score += min(features['exclamation_count'] * 5, 15)
        score += features['has_account_words'] * 15
        score += int(features['caps_ratio'] > 0.2) * 10
        score += sum(votes) * 10  # Add model votes weight
        return min(score, 100)

    def get_model_info(self):
        """Return model metadata."""
        return {
            'models': list(self.models.keys()),
            'scores': self.model_scores,
            'trained': self.is_trained,
            'dataset_size': len(PHISHING_MESSAGES) + len(LEGITIMATE_MESSAGES)
        }
