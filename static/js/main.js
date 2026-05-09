const PHISHING_SAMPLE = "URGENT: Your bank account has been suspended due to suspicious activity! Verify your identity IMMEDIATELY at http://secure-bank-verify.xyz or your account will be PERMANENTLY CLOSED within 24 hours. Call 1-800-000-FAKE now!";
const LEGIT_SAMPLE = "Hi! Just a reminder that our team meeting is scheduled for tomorrow at 10 AM in Conference Room B. Please bring your quarterly report. Let me know if you have any questions. Thanks!";

function loadSample(type) {
  const ta = document.getElementById('messageInput');
  ta.value = type === 'phishing' ? PHISHING_SAMPLE : LEGIT_SAMPLE;
  ta.focus();
}

function clearAll() {
  document.getElementById('messageInput').value = '';
  document.getElementById('resultSection').style.display = 'none';
}

async function analyzeMessage() {
  const message = document.getElementById('messageInput').value.trim();
  if (!message) { alert('Please enter a message to analyze.'); return; }

  document.getElementById('loader').style.display = 'flex';
  document.getElementById('resultSection').style.display = 'none';

  try {
    const res = await fetch('/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message })
    });
    const data = await res.json();
    renderResults(data);
  } catch (err) {
    alert('Error connecting to server. Make sure Flask is running.');
    console.error(err);
  } finally {
    document.getElementById('loader').style.display = 'none';
  }
}

function renderResults(data) {
  const section = document.getElementById('resultSection');
  const isPhishing = data.is_phishing;

  // ── Verdict Banner ──
  const banner = document.getElementById('verdictBanner');
  banner.className = 'verdict-banner ' + (isPhishing ? 'danger' : 'safe');
  document.getElementById('verdictIcon').textContent = isPhishing ? '⚠️' : '✅';
  document.getElementById('verdictTitle').textContent = isPhishing ? '⚡ PHISHING / SCAM DETECTED' : '✔ MESSAGE APPEARS LEGITIMATE';
  document.getElementById('verdictSub').textContent = isPhishing
    ? 'This message shows characteristics of a phishing or scam attempt.'
    : 'No significant threat indicators found in this message.';

  // Risk score
  const riskVal = document.getElementById('riskValue');
  const riskBar = document.getElementById('riskBar');
  riskVal.textContent = data.risk_score;
  riskBar.style.width = '0%';
  setTimeout(() => { riskBar.style.width = data.risk_score + '%'; }, 50);

  // ── Model Cards ──
  const cards = document.getElementById('modelCards');
  cards.innerHTML = '';
  for (const [name, result] of Object.entries(data.model_results)) {
    const isP = result.label === 1;
    const card = document.createElement('div');
    card.className = 'model-card ' + (isP ? 'phishing' : 'legit');
    card.innerHTML = `
      <div class="model-name">${name}</div>
      <div class="model-verdict ${isP ? 'phishing' : 'legit'}">${result.prediction}</div>
      <div class="model-confidence">Confidence: ${result.confidence}%</div>
      <div class="model-conf-bar" style="width:${result.confidence}%"></div>
    `;
    cards.appendChild(card);
  }

  // ── Features ──
  const feats = document.getElementById('featuresGrid');
  feats.innerHTML = '';

  const featureMap = [
    { key: 'url_count',          label: 'Suspicious URLs',       alertIf: v => v > 0,   fmt: v => v > 0 ? `${v} found` : 'None' },
    { key: 'has_urgency',        label: 'Urgency Language',      alertIf: v => v === 1, fmt: v => v ? 'Detected' : 'Not Found' },
    { key: 'has_money',          label: 'Money / Prize Bait',    alertIf: v => v === 1, fmt: v => v ? 'Detected' : 'Not Found' },
    { key: 'has_threat',         label: 'Threat / Legal Scare',  alertIf: v => v === 1, fmt: v => v ? 'Detected' : 'Not Found' },
    { key: 'has_account_words',  label: 'Account / Creds Words', alertIf: v => v === 1, fmt: v => v ? 'Detected' : 'Not Found' },
    { key: 'exclamation_count',  label: 'Exclamation Marks',     alertIf: v => v > 1,   fmt: v => `${v}` },
    { key: 'caps_ratio',         label: 'Excessive Caps',        alertIf: v => v > 0.2, fmt: v => `${Math.round(v*100)}%` },
    { key: 'has_phone',          label: 'Phone Number',          alertIf: v => v === 1, fmt: v => v ? 'Found' : 'Not Found' },
    { key: 'word_count',         label: 'Word Count',            alertIf: () => false,  fmt: v => `${v} words` },
  ];

  featureMap.forEach(f => {
    const val = data.features[f.key];
    const isAlert = f.alertIf(val);
    const item = document.createElement('div');
    item.className = 'feature-item ' + (isAlert ? 'alert' : 'ok');
    item.innerHTML = `
      <div class="feature-dot"></div>
      <div>
        <div class="feature-label">${f.label}</div>
        <div class="feature-value">${f.fmt(val)}</div>
      </div>
    `;
    feats.appendChild(item);
  });

  section.style.display = 'block';
  section.scrollIntoView({ behavior: 'smooth' });
}

// Allow Ctrl+Enter to analyze
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') analyzeMessage();
});
