from reportlab.platypus import SimpleDocTemplate, Paragraph
from reportlab.lib.styles import getSampleStyleSheet

def generate_executive_pdf(summary: dict, path: str):
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(path)
    story = []

    story.append(Paragraph("<b>Cyber Risk Assessment – Executive Summary</b>", styles["Title"]))
    story.append(Paragraph(f"Scan Type: {summary.get('scan_type')}", styles["Normal"]))
    story.append(Paragraph(f"Total Hosts: {summary.get('hosts')}", styles["Normal"]))
    story.append(Paragraph(f"Total Vulnerabilities: {summary.get('vulns')}", styles["Normal"]))
    story.append(Paragraph(f"Risk Level: {summary.get('risk_level')}", styles["Normal"]))
    story.append(Paragraph(f"Threat Score: {summary.get('threat_score')}", styles["Normal"]))

    doc.build(story)
