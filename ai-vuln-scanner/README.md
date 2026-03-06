# AI Vulnerability Scanner

AI-powered web security scanner using Google Gemini AI — finds SQLi, XSS, CSRF, misconfigurations and explains every finding with code fixes.

## Setup (Windows)

1. Extract zip
2. Open folder in terminal
3. python -m venv venv
4. venv\Scripts\activate
5. pip install -r requirements.txt
6. Rename .env.example to .env and add your GEMINI_API_KEY
7. python app.py
8. Open http://127.0.0.1:5000

## Setup (Ubuntu/Linux)

1. python3 -m venv venv
2. source venv/bin/activate
3. pip install -r requirements.txt
4. cp .env.example .env && nano .env
5. python3 app.py

## Get Free Gemini API Key

1. Go to aistudio.google.com
2. Sign in with Google
3. Click Get API Key
4. Create API Key — copy it
5. Paste in .env as GEMINI_API_KEY=your-key

## Deploy on Railway

1. Push to GitHub
2. Connect repo on railway.app
3. Add GEMINI_API_KEY and SECRET_KEY as variables
4. Generate domain — done!

## Legal Warning

Only scan websites you own or have explicit permission to test.
