import os
from dotenv import load_dotenv

# Load environment variables from .env
load_dotenv()

class Config:
    def __init__(self):
        # NVD API key (optional)
        self.nvd_api_key = os.getenv('NVD_API_KEY')
        
        # Snyk API key (optional)
        self.snyk_api_key = os.getenv('SNYK_API_KEY')
        
        # Output directory for reports
        self.output_dir = os.getenv('OUTPUT_DIR', './output')
        
        # Default report format
        self.default_format = os.getenv('DEFAULT_FORMAT', 'json')
        
    def get_nvd_api_key(self):
        """Gets the NVD API key if configured."""
        return self.nvd_api_key
    
    def get_snyk_api_key(self):
        """Gets the Snyk API key if configured."""
        return self.snyk_api_key

# Global configuration instance
config = Config()
