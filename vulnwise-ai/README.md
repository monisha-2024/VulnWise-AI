# VulnWise AI - Personalised Vulnerability Triage

VulnWise AI is an AI-powered vulnerability prioritisation tool that understands your system context and tells you what to fix first. 
Traditional vulnerability management ranks vulnerabilities using generic severity scores (CVSS), but the same vulnerability can have completely different levels of risk depending on the user's specific environment.

VulnWise AI solves this by combining **Vulnerability Context + System Context** to generate a **Personalised Risk** and **Prioritised Remediation** plan using the Featherless AI LLM logic and deterministic scoring.

## Features
- Personalised Vulnerability Analysis
- Deterministic Risk Scoring Engine
- Featherless AI Integration for clear Explainable AI
- Vulnerability History and Reporting
- Side-by-side Scenario Comparisons for Demo

## Setup Instructions

1. Clone or copy the project.
2. Ensure you have Python 3.8+ installed.
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and set your `FEATHERLESS_API_KEY`:
   ```bash
   cp .env.example .env
   # Edit .env and add your API key
   ```
5. Initialize the database and run the application:
   ```bash
   flask run
   ```
6. The application will be available at `http://127.0.0.1:5000/`.

## Architecture
- **Frontend**: HTML5, Tailwind CSS, Chart.js, Vanilla JS.
- **Backend**: Python, Flask.
- **Database**: SQLite, SQLAlchemy.
- **AI**: Featherless API via OpenAI Python Client.
