def calculate_risk(vuln_context, system_context):
    """
    Calculate a deterministic risk score from 0-100 based on Vulnerability + System Context.
    """
    score = 0
    risk_factors = []

    # Base CVSS Contribution (Max 30 points)
    # E.g. CVSS 10.0 -> 30 points, CVSS 5.0 -> 15 points
    cvss = vuln_context.get('cvss_score', 0)
    cvss_points = min((cvss / 10.0) * 30, 30)
    score += cvss_points
    if cvss >= 7.0:
        risk_factors.append(f"High technical severity (CVSS: {cvss})")

    # Asset Criticality Contribution (Max 25 points)
    criticality = system_context.get('asset_criticality', 'Low')
    criticality_map = {
        'Low': 5,
        'Medium': 10,
        'High': 18,
        'Critical': 25
    }
    crit_points = criticality_map.get(criticality, 5)
    score += crit_points
    if criticality in ['High', 'Critical']:
        risk_factors.append(f"Target is a {criticality.lower()} asset")

    # Internet Exposure Contribution (Max 15 points)
    if system_context.get('internet_exposed'):
        score += 15
        risk_factors.append("System is internet-facing (accessible to external attackers)")

    # Exploit Availability Contribution (Max 15 points)
    if vuln_context.get('exploit_available'):
        score += 15
        risk_factors.append("A public exploit is available for this vulnerability")

    # Sensitive Data / Business Impact (Max 15 points)
    business = system_context.get('business_importance', 'Low')
    biz_map = {
        'Low': 0,
        'Medium': 5,
        'High': 10,
        'Critical': 15
    }
    biz_points = biz_map.get(business, 0)
    
    if system_context.get('sensitive_data'):
        biz_points = max(biz_points, 10) # At least 10 if sensitive data
        risk_factors.append("System handles sensitive data")
        
    score += biz_points
    
    if business in ['High', 'Critical'] and not system_context.get('sensitive_data'):
        risk_factors.append(f"High business impact ({business})")

    # Cap at 100
    final_score = int(min(score, 100))

    # Determine Priority
    if final_score < 25:
        priority = "Low"
    elif final_score < 50:
        priority = "Medium"
    elif final_score < 75:
        priority = "High"
    else:
        priority = "Critical"

    return final_score, priority, risk_factors
