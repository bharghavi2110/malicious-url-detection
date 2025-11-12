import streamlit as st
import joblib
import pandas as pd
from urllib.parse import urlparse
import re

st.set_page_config(page_title="Malicious URL Detection System")
st.title("🌐 Malicious URL Detection App")
st.write("Classify whether a given URL is **benign** or **defacement**.")

# Load your model, label encoder, and feature columns
@st.cache_resource
def load_model():
    with open('best_model.pkl', 'rb') as f:
        model = joblib.load(f)
    with open('label_encoder.pkl', 'rb') as f:
        le = joblib.load(f)
    with open('feature_columns.pkl', 'rb') as f:
        feature_columns = joblib.load(f)
    return model, le, feature_columns

model, le, feature_columns = load_model()

# Feature extraction function
def extract_features(url):
    parsed = urlparse(url)
    features = {}
    features['url_length'] = len(url)
    features['hostname_length'] = len(parsed.netloc)
    features['path_length'] = len(parsed.path)
    features['count_dots'] = url.count('.')
    features['count_hyphens'] = url.count('-')
    features['count_underscores'] = url.count('_')
    features['count_slashes'] = url.count('/')
    features['count_question'] = url.count('?')
    features['count_equals'] = url.count('=')
    features['count_http'] = url.lower().count('http')
    features['count_https'] = url.lower().count('https')
    features['count_www'] = url.lower().count('www')
    features['has_ip'] = int(bool(re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', url)))
    features['is_https'] = int(parsed.scheme == 'https')
    features['tld'] = parsed.netloc.split('.')[-1] if '.' in parsed.netloc else ''
    # One-hot encode TLDs
    for col in feature_columns:
        if col.startswith('tld_'):
            features[col] = (features['tld'] == col[4:])
    features.pop('tld', None)
    return features

# User input
url_input = st.text_input("Enter the URL to check:")

if st.button("Predict"):
    if url_input.strip() == "":
        st.warning("Please enter a URL before predicting.")
    else:
        features = extract_features(url_input)
        features_df = pd.DataFrame([features])

        # Ensure columns match
        for col in feature_columns:
            if col not in features_df.columns:
                features_df[col] = 0
        features_df = features_df[feature_columns]

        pred = model.predict(features_df)[0]
        pred_label = le.inverse_transform([pred])[0]

        if pred_label == 'benign':
            st.success(f"✅ The URL is predicted as **{pred_label.upper()}**.")
        else:
            st.error(f"⚠️ The URL is predicted as **{pred_label.upper()}**.")
