import os
import json
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv
from models.database import db, VulnerabilityHistory
from services.risk_engine import calculate_risk
from services.featherless_service import analyze_with_ai
from services.data_loader import load_profiles, calculate_automated_triage

load_dotenv()

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///vulnwise.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

with app.app_context():
    db.create_all()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/analyze', methods=['GET', 'POST'])
def analyze():
    if request.method == 'POST':
        # Get data from form
        data = request.form
        
        # We need to construct context for risk engine and AI
        cve_id = data.get('cve_id')
        cvss_score = float(data.get('cvss_score', 0))
        severity = data.get('severity')
        description = data.get('description')
        exploit_available = data.get('exploit_available') == 'Yes'
        
        asset_name = data.get('asset_name')
        asset_type = data.get('asset_type')
        asset_criticality = data.get('asset_criticality')
        internet_exposed = data.get('internet_exposed') == 'Yes'
        sensitive_data = data.get('sensitive_data') == 'Yes'
        affected_users = data.get('affected_users')
        business_importance = data.get('business_importance')

        vulnerability_context = {
            'cve_id': cve_id,
            'cvss_score': cvss_score,
            'severity': severity,
            'description': description,
            'exploit_available': exploit_available
        }
        
        system_context = {
            'asset_name': asset_name,
            'asset_type': asset_type,
            'asset_criticality': asset_criticality,
            'internet_exposed': internet_exposed,
            'sensitive_data': sensitive_data,
            'affected_users': affected_users,
            'business_importance': business_importance
        }
        
        # 1. Deterministic Risk Scoring
        risk_score, priority, risk_factors = calculate_risk(vulnerability_context, system_context)
        
        # 2. AI Reasoning (Explainable AI)
        ai_result = analyze_with_ai(vulnerability_context, system_context, risk_score, priority, risk_factors)
        
        # If API failed, ai_result will have a fallback explanation
        
        # Prepare full result object
        result = {
            'cve_id': cve_id,
            'description': description,
            'cvss': cvss_score,
            'severity': severity,
            'system_context': system_context,
            'risk_score': risk_score,
            'priority': priority,
            'risk_factors': risk_factors,
            'explanation': ai_result.get('explanation', 'Explanation unavailable.'),
            'recommended_actions': ai_result.get('recommended_actions', []),
            'recommended_timeline': ai_result.get('recommended_timeline', 'N/A')
        }

        # 3. Save to History
        history_record = VulnerabilityHistory(
            cve_id=cve_id,
            risk_score=risk_score,
            priority=priority,
            asset_name=asset_name,
            analysis_data=json.dumps(result)
        )
        db.session.add(history_record)
        db.session.commit()

        # Render dashboard with results
        return render_template('dashboard.html', result=result)

    return render_template('analyze.html')

@app.route('/history')
def history():
    records = VulnerabilityHistory.query.order_by(VulnerabilityHistory.date_analyzed.desc()).all()
    return render_template('history.html', records=records)

@app.route('/history/<int:record_id>/status', methods=['POST'])
def update_status(record_id):
    record = VulnerabilityHistory.query.get_or_404(record_id)
    data = request.json
    if 'status' in data:
        record.status = data['status']
        db.session.commit()
        return jsonify({'success': True})
    return jsonify({'success': False}), 400

@app.route('/compare')
def compare():
    return render_template('compare.html')

@app.route('/automated', methods=['GET', 'POST'])
def automated():
    profiles = load_profiles()
    if request.method == 'POST':
        org_id = request.form.get('org_id')
        if org_id:
            org_profile, top5 = calculate_automated_triage(org_id)
            if org_profile:
                return render_template('top5.html', profile=org_profile, top5=top5)
    
    return render_template('automated.html', profiles=profiles)

if __name__ == '__main__':
    app.run(debug=True)
