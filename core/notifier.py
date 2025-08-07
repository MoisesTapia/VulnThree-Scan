# notifier.py

import json
import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from .config import config

class Notifier:
    def __init__(self):
        self.notifications = []
        self.output_dir = config.output_dir
        
    def add_notification(self, notification_type, message, details=None):
        """Añade una notificación al sistema."""
        notification = {
            "type": notification_type,
            "message": message,
            "details": details or {},
            "timestamp": self._get_timestamp()
        }
        self.notifications.append(notification)
        
    def _get_timestamp(self):
        """Obtiene la marca de tiempo actual."""
        from datetime import datetime
        return datetime.now().isoformat()
    
    def save_notifications(self, filename=None):
        """Guarda las notificaciones en un archivo JSON."""
        if not filename:
            filename = os.path.join(self.output_dir, "notifications.json")
        
        # Crear directorio de salida si no existe
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.notifications, f, indent=2, ensure_ascii=False)
        
        print(f"Notifications saved in: {filename}")
        
    def send_email_notification(self, subject, body, recipient=None):
        """Envía una notificación por correo electrónico."""
        # Obtener configuración de correo electrónico
        smtp_server = os.getenv('SMTP_SERVER')
        smtp_port = os.getenv('SMTP_PORT', 587)
        smtp_user = os.getenv('SMTP_USER')
        smtp_password = os.getenv('SMTP_PASSWORD')
        email_recipient = recipient or os.getenv('EMAIL_RECIPIENT')
        
        # Verificar que tenemos la configuración necesaria
        if not all([smtp_server, smtp_user, smtp_password, email_recipient]):
            print("⚠️  Email setup is incomplete. Email notification cannot be sent..")
            return False
        
        try:
            # Crear mensaje
            msg = MIMEMultipart()
            msg['From'] = smtp_user
            msg['To'] = email_recipient
            msg['Subject'] = subject
            
            # Añadir cuerpo del mensaje
            msg.attach(MIMEText(body, 'plain', 'utf-8'))
            
            # Conectar al servidor SMTP y enviar
            server = smtplib.SMTP(smtp_server, smtp_port)
            server.starttls()
            server.login(smtp_user, smtp_password)
            server.send_message(msg)
            server.quit()
            
            print(f"📧 Notification sent by email to {email_recipient}")
            return True
        except Exception as e:
            print(f"❌ Error sending email notification: {str(e)}")
            return False
    
    def generate_vulnerability_alert(self, lib, version, vuln_data):
        """Genera una alerta de vulnerabilidad para notificación."""
        vuln_id = vuln_data.get('id', 'N/A')
        summary = vuln_data.get('summary', 'No description available')
        severity = vuln_data.get('severity', {})
        
        # Extraer score de severidad
        severity_score = "N/A"
        if isinstance(severity, dict):
            severity_score = severity.get('score', 'N/A')
        
        message = f"New vulnerability found in {lib}=={version}"
        details = {
            "vulnerability_id": vuln_id,
            "severity_score": severity_score,
            "summary": summary
        }
        
        self.add_notification("VULNERABILITY_ALERT", message, details)
        
        # Si es una vulnerabilidad crítica, enviar notificación inmediata
        if isinstance(severity_score, (int, float)) and severity_score >= 9.0:
            subject = f"🚨 CRITICAL VULNERABILITY: {lib}=={version} ({vuln_id})"
            body = f"""
A critical vulnerability has been detected in one of its dependencies:

Library: {lib}
Version: {version}
Vulnerability ID: {vuln_id}
CVSS Score: {severity_score}
Summary: {summary}

Recommendation: Update this dependency immediately.
"""
            self.send_email_notification(subject, body)
    
    def check_for_new_vulnerabilities(self, current_scan_results, previous_scan_file=None):
        """Compare the current scan results with previous scans to detect new vulnerabilities."""
        if not previous_scan_file:
            previous_scan_file = os.path.join(self.output_dir, "previous_scan.json")
        
        # Load previous scan results if they exist
        previous_results = {}
        if os.path.exists(previous_scan_file):
            try:
                with open(previous_scan_file, 'r', encoding='utf-8') as f:
                    previous_results = json.load(f)
            except Exception as e:
                print(f"⚠️  Error loading previous scan results: {str(e)}")
        
        # Compare results
        new_vulns = []
        for lib, data in current_scan_results.items():
            current_vulns = self._extract_vulnerabilities(data)
            previous_vulns = self._extract_vulnerabilities(previous_results.get(lib, {}))
            
            # Find new vulnerabilities
            current_ids = {v.get('id') for v in current_vulns if v.get('id')}
            previous_ids = {v.get('id') for v in previous_vulns if v.get('id')}
            
            new_ids = current_ids - previous_ids
            for vuln in current_vulns:
                if vuln.get('id') in new_ids:
                    new_vulns.append((lib, data.get('version', 'unknown'), vuln))
        
        # Generate alerts for new vulnerabilities
        for lib, version, vuln in new_vulns:
            self.generate_vulnerability_alert(lib, version, vuln)
            
        # Save current results for future comparisons
        try:
            os.makedirs(os.path.dirname(previous_scan_file), exist_ok=True)
            with open(previous_scan_file, 'w', encoding='utf-8') as f:
                json.dump(current_scan_results, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"⚠️  Error saving current scan results: {str(e)}")
        
        return len(new_vulns)
    
    def _extract_vulnerabilities(self, data):
        """Extract the list of vulnerabilities from the scan results."""
        # Handle different result formats
        if "sources" in data:
            # Format from vulnerability_scanner.py
            vulns = []
            for source_data in data.get("sources", {}).values():
                vulns.extend(source_data.get("vulnerabilities", []))
            return vulns
        else:
            # Format from scanner.py
            return data.get("vulnerabilities", [])
    
    def get_summary(self):
        """Get a summary of notifications."""
        if not self.notifications:
            return "No notifications."
        
        # Count notification types
        counts = {}
        for notification in self.notifications:
            notif_type = notification["type"]
            counts[notif_type] = counts.get(notif_type, 0) + 1
        
        summary = "Notification summary:\n"
        for notif_type, count in counts.items():
            summary += f"- {notif_type}: {count}\n"
        
        return summary
