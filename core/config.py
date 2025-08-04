import os
from dotenv import load_dotenv

# Cargar variables de entorno desde .env
load_dotenv()

class Config:
    def __init__(self):
        # Clave API de NVD (opcional)
        self.nvd_api_key = os.getenv('NVD_API_KEY')
        
        # Clave API de Snyk (opcional)
        self.snyk_api_key = os.getenv('SNYK_API_KEY')
        
        # Directorio de salida para reportes
        self.output_dir = os.getenv('OUTPUT_DIR', './output')
        
        # Formato de reporte predeterminado
        self.default_format = os.getenv('DEFAULT_FORMAT', 'json')
        
    def get_nvd_api_key(self):
        """Obtiene la clave API de NVD si está configurada."""
        return self.nvd_api_key
    
    def get_snyk_api_key(self):
        """Obtiene la clave API de Snyk si está configurada."""
        return self.snyk_api_key

# Instancia global de configuración
config = Config()
