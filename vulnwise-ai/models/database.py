from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class VulnerabilityHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    cve_id = db.Column(db.String(50), nullable=False)
    risk_score = db.Column(db.Integer, nullable=False)
    priority = db.Column(db.String(20), nullable=False)
    asset_name = db.Column(db.String(100), nullable=False)
    date_analyzed = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default='Open') # Open, In Progress, Resolved
    
    # Store full JSON result for report generation if needed
    analysis_data = db.Column(db.Text, nullable=True) 

    def to_dict(self):
        return {
            'id': self.id,
            'cve_id': self.cve_id,
            'risk_score': self.risk_score,
            'priority': self.priority,
            'asset_name': self.asset_name,
            'date_analyzed': self.date_analyzed.strftime('%Y-%m-%d %H:%M:%S'),
            'status': self.status
        }
