import json
import csv
import os

def load_profiles():
    profiles_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'profiles.json')
    try:
        with open(profiles_path, 'r') as f:
            data = json.load(f)
            return data.get('organizations', [])
    except Exception as e:
        print(f"Error loading profiles: {e}")
        return []

def load_vulnerabilities():
    vuln_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'vulnerabilities.csv')
    vulnerabilities = []
    try:
        with open(vuln_path, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                vulnerabilities.append({
                    'cve_id': row['cve_id'],
                    'product_name': row['product_name'],
                    'cvss_base_score': float(row['cvss_base_score']) if row['cvss_base_score'] else 0.0,
                    'cisa_kev': row['cisa_kev'].strip().lower() == 'true',
                    'first_epss': float(row['first_epss']) if row['first_epss'] else 0.0
                })
        return vulnerabilities
    except Exception as e:
        print(f"Error loading vulnerabilities: {e}")
        return []

def calculate_automated_triage(org_id):
    profiles = load_profiles()
    org_profile = next((p for p in profiles if p['org_id'] == org_id), None)
    
    if not org_profile:
        return None, []
        
    vulnerabilities = load_vulnerabilities()
    
    weights = org_profile.get('weight_modifiers', {})
    w_cvss = weights.get('cvss_weight', 0.33)
    w_kev = weights.get('cisa_kev_weight', 0.33)
    w_epss = weights.get('first_epss_weight', 0.33)
    
    critical_products = set(org_profile.get('critical_products', []))
    
    scored_vulns = []
    
    for v in vulnerabilities:
        # Normalization
        # CVSS: 0 to 1
        norm_cvss = v['cvss_base_score'] / 10.0
        
        # KEV: 1.0 if True, 0.0 if False
        norm_kev = 1.0 if v['cisa_kev'] else 0.0
        
        # EPSS: already 0 to 1
        norm_epss = v['first_epss']
        
        # Calculate base risk score (0 to 100)
        base_score = (norm_cvss * w_cvss + norm_kev * w_kev + norm_epss * w_epss) * 100
        
        # Contextual boost
        is_critical = v['product_name'] in critical_products
        
        if is_critical:
            # Boost score significantly if it affects a critical product
            final_score = min(base_score * 1.5 + 20, 100)
        else:
            # Penalty if it's not a critical product (e.g., test system or not used)
            final_score = base_score * 0.5
            
        # Determine Priority Level
        if final_score < 25:
            priority = "Low"
        elif final_score < 50:
            priority = "Medium"
        elif final_score < 75:
            priority = "High"
        else:
            priority = "Critical"
            
        factors = []
        if is_critical:
            factors.append(f"Product '{v['product_name']}' is mission-critical.")
        else:
            factors.append(f"Product '{v['product_name']}' is not marked as critical.")
            
        if v['cisa_kev']:
            factors.append("Known to be actively exploited (CISA KEV).")
        if v['cvss_base_score'] >= 8.0:
            factors.append(f"High technical severity (CVSS: {v['cvss_base_score']}).")
            
        action = "Apply vendor patch immediately" if priority in ["High", "Critical"] else "Schedule for next patching cycle"
            
        scored_vulns.append({
            'cve_id': v['cve_id'],
            'product_name': v['product_name'],
            'cvss': v['cvss_base_score'],
            'kev': v['cisa_kev'],
            'epss': v['first_epss'],
            'score': round(final_score),
            'priority': priority,
            'factors': factors,
            'action': action,
            'is_critical': is_critical
        })
        
    # Sort by score descending
    scored_vulns.sort(key=lambda x: x['score'], reverse=True)
    
    # Return top 5
    return org_profile, scored_vulns[:5]
