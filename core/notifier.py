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
        
        print(f"Notificaciones guardadas en: {filename}")
        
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
            print("⚠️  Configuración de correo electrónico incompleta. No se puede enviar notificación por email.")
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
            
            print(f"📧 Notificación enviada por email a {email_recipient}")
            return True
        except Exception as e:
            print(f"❌ Error al enviar notificación por email: {str(e)}")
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
        
        message = f"Nueva vulnerabilidad encontrada en {lib}=={version}"
        details = {
            "vulnerability_id": vuln_id,
            "severity_score": severity_score,
            "summary": summary
        }
        
        self.add_notification("VULNERABILITY_ALERT", message, details)
        
        # Si es una vulnerabilidad crítica, enviar notificación inmediata
        if isinstance(severity_score, (int, float)) and severity_score >= 9.0:
            subject = f"🚨 VULNERABILIDAD CRÍTICA: {lib}=={version} ({vuln_id})"
            body = f"""
Se ha detectado una vulnerabilidad crítica en una de sus dependencias:

Librería: {lib}
Versión: {version}
ID de Vulnerabilidad: {vuln_id}
Score CVSS: {severity_score}
Resumen: {summary}

Recomendación: Actualice inmediatamente esta dependencia.
"""
            self.send_email_notification(subject, body)
    
    def check_for_new_vulnerabilities(self, current_scan_results, previous_scan_file=None):
        """Compara los resultados actuales con los anteriores para detectar nuevas vulnerabilidades."""
        if not previous_scan_file:
            previous_scan_file = os.path.join(self.output_dir, "previous_scan.json")
        
        # Cargar resultados anteriores si existen
        previous_results = {}
        if os.path.exists(previous_scan_file):
            try:
                with open(previous_scan_file, 'r', encoding='utf-8') as f:
                    previous_results = json.load(f)
            except Exception as e:
                print(f"⚠️  Error al cargar resultados anteriores: {str(e)}")
        
        # Comparar resultados
        new_vulns = []
        for lib, data in current_scan_results.items():
            current_vulns = self._extract_vulnerabilities(data)
            previous_vulns = self._extract_vulnerabilities(previous_results.get(lib, {}))
            
            # Encontrar vulnerabilidades nuevas
            current_ids = {v.get('id') for v in current_vulns if v.get('id')}
            previous_ids = {v.get('id') for v in previous_vulns if v.get('id')}
            
            new_ids = current_ids - previous_ids
            for vuln in current_vulns:
                if vuln.get('id') in new_ids:
                    new_vulns.append((lib, data.get('version', 'unknown'), vuln))
        
        # Generar alertas para nuevas vulnerabilidades
        for lib, version, vuln in new_vulns:
            self.generate_vulnerability_alert(lib, version, vuln)
            
        # Guardar resultados actuales para futuras comparaciones
        try:
            os.makedirs(os.path.dirname(previous_scan_file), exist_ok=True)
            with open(previous_scan_file, 'w', encoding='utf-8') as f:
                json.dump(current_scan_results, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"⚠️  Error al guardar resultados actuales: {str(e)}")
        
        return len(new_vulns)
    
    def _extract_vulnerabilities(self, data):
        """Extrae la lista de vulnerabilidades de los datos de escaneo."""
        # Manejar diferentes formatos de resultados
        if "sources" in data:
            # Formato de vulnerabilidad_scanner.py
            vulns = []
            for source_data in data.get("sources", {}).values():
                vulns.extend(source_data.get("vulnerabilities", []))
            return vulns
        else:
            # Formato directo de scanner.py
            return data.get("vulnerabilities", [])
    
    def get_summary(self):
        """Obtiene un resumen de las notificaciones."""
        if not self.notifications:
            return "No hay notificaciones."
        
        # Contar tipos de notificaciones
        counts = {}
        for notification in self.notifications:
            notif_type = notification["type"]
            counts[notif_type] = counts.get(notif_type, 0) + 1
        
        summary = "Resumen de notificaciones:\n"
        for notif_type, count in counts.items():
            summary += f"- {notif_type}: {count}\n"
        
        return summary
