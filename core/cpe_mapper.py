import requests
import json

def map_package_to_cpe(package_name):
    """Mapea un nombre de paquete Python a CPE usando la API de NVD."""
    try:
        # URL de la API de NVD para buscar CPE
        url = f"https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch={package_name}"
        
        # Hacer la solicitud a la API
        response = requests.get(url)
        
        # Verificar si la solicitud fue exitosa
        if response.status_code == 200:
            data = response.json()
            
            # Buscar CPEs relacionados con el paquete
            if "products" in data and data["products"]:
                # Tomar el primer CPE encontrado como ejemplo
                # En una implementación más completa, se debería hacer una selección más inteligente
                cpe = data["products"][0]["cpe"]
                return cpe.get("cpeName", None)
        
        return None
    except Exception as e:
        print(f"Error mapeando {package_name} a CPE: {str(e)}")
        return None

def search_cve_by_cpe(cpe_name, api_key=None):
    """Busca CVEs usando un nombre CPE."""
    try:
        # Construir la URL de búsqueda
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={cpe_name}"
        
        # Agregar clave API si se proporciona
        headers = {}
        if api_key:
            headers["apiKey"] = api_key
        
        # Hacer la solicitud a la API
        response = requests.get(url, headers=headers)
        
        # Verificar si la solicitud fue exitosa
        if response.status_code == 200:
            return response.json()
        
        return None
    except Exception as e:
        print(f"Error searching for CVE for {cpe_name}: {str(e)}")
        return None
