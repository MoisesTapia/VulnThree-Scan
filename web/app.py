from flask import Flask, render_template, request, jsonify, send_from_directory, redirect, url_for, session, flash
from flask_cors import CORS
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
import sys
import os

# Add the parent directory to the path so we can import core modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.scanner import scan_from_requirements, _scan_from_requirements_internal
from core.utils import get_resolved_dependencies_list
from core.vulnerability_scanner import scan_multiple_libraries
from core.multi_db_formatter import mostrar_resultados_detallados
from core.license_analyzer import analyze_single_package, analyze_requirements_file, format_license_results
from web.db import Database

class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

app = Flask(__name__, static_folder='static', template_folder='templates')
CORS(app)  # Enable CORS for all routes
app.secret_key = 'your-secret-key-change-this-in-production'  # Add a secret key for session management

# Initialize Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    # Retrieve user from database
    user_data = db.get_user_by_id(user_id)
    if user_data:
        return User(user_data['id'], user_data['username'])
    return None

db = Database()

@app.route('/')
@login_required
def index():
    """Serve the main page"""
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        user_data = db.get_user_by_username(username)
        if user_data and db.verify_user(username, password):
            user = User(user_data['id'], username)
            login_user(user)
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if db.user_exists(username):
            flash('Username already exists')
        else:
            if db.create_user(username, password):
                flash('User created successfully')
                return redirect(url_for('login'))
            else:
                flash('Error creating user')
    
    return render_template('register.html')

# Static files are automatically served from the 'static' folder

@app.route('/api/scan', methods=['POST'])
def scan_package():
    """API endpoint to scan a package for vulnerabilities"""
    try:
        data = request.get_json()
        package_name = data.get('package')
        package_version = data.get('version', None)
        
        if not package_name:
            return jsonify({'error': 'Package name is required'}), 400
        
        # Format package name with version if provided
        if package_version:
            package_identifier = f"{package_name}=={package_version}"
        else:
            package_identifier = package_name
        
        # Scan for vulnerabilities using multiple databases
        results = scan_multiple_libraries([package_identifier])
        
        # Extract the result for the single package
        package_result = results.get(package_name, {})
        
        # Format results for web interface
        # Combine vulnerabilities from all sources
        all_vulnerabilities = []
        sources = package_result.get('sources', {})
        
        for source, source_data in sources.items():
            if 'error' not in source_data:
                vulns = source_data.get('vulnerabilities', [])
                # Add source information to each vulnerability
                for vuln in vulns:
                    vuln_copy = vuln.copy()
                    vuln_copy['source'] = source.upper()
                    # Ensure severity is a string, not a list or dict
                    if not isinstance(vuln_copy.get('severity'), str):
                        vuln_copy['severity'] = str(vuln_copy.get('severity', 'UNKNOWN'))
                    all_vulnerabilities.append(vuln_copy)
        
        formatted_results = {
            'version': package_result.get('version', 'unknown'),
            'vulnerabilities': all_vulnerabilities
        }
        
        return jsonify({
            'package': package_identifier,
            'results': formatted_results
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/scan-requirements', methods=['POST'])
def scan_requirements():
    """API endpoint to scan packages from requirements file content"""
    try:
        data = request.get_json()
        requirements_content = data.get('requirements')
        
        if not requirements_content:
            return jsonify({'error': 'Requirements content is required'}), 400
        
        # Write requirements to a temporary file
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write(requirements_content)
            temp_file = f.name
        
        try:
            # Scan requirements using the internal function to avoid sanitizing the file path
            results = _scan_from_requirements_internal(temp_file)
            
            # Format results for web interface
            formatted_results = {}
            for lib, data in results.items():
                formatted_results[lib] = {
                    'version': data.get('version', 'unknown'),
                    'vulnerabilities': data.get('vulnerabilities', [])
                }
            
            return jsonify({
                'results': formatted_results
            })
        finally:
            # Clean up temporary file
            os.unlink(temp_file)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/analyze-license', methods=['POST'])
def analyze_license():
    """API endpoint to analyze license for a single package"""
    try:
        data = request.get_json()
        package_name = data.get('package')
        package_version = data.get('version', None)
        
        if not package_name:
            return jsonify({'error': 'Package name is required'}), 400
        
        # Format package name with version if provided
        if package_version:
            package_identifier = f"{package_name}=={package_version}"
        else:
            package_identifier = package_name
        
        # Extract just the package name without version for license analysis
        pkg_name = package_name.split('==')[0] if '==' in package_name else package_name
        
        # Analyze license
        result = analyze_single_package(pkg_name)
        
        # Format result for web interface
        formatted_result = {
            'package': package_identifier,
            'name': result.get('name', 'Unknown'),
            'version': result.get('version', 'Unknown'),
            'license': result.get('license', 'Unknown'),
            'licenses': result.get('licenses', 'Unknown'),
            'license_classification': result.get('license_classification', 'Unknown'),
            'is_problematic': result.get('is_problematic', False),
            'author': result.get('author', 'Unknown'),
            'home_page': result.get('home_page', 'Unknown'),
            'license_source': result.get('license_source', 'Unknown')
        }
        
        # Add error information if present
        if 'error' in result:
            formatted_result['error'] = result['error']
        
        return jsonify(formatted_result)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/analyze-licenses-file', methods=['POST'])
def analyze_licenses_file():
    """API endpoint to analyze licenses from requirements file content"""
    try:
        data = request.get_json()
        requirements_content = data.get('requirements')
        
        if not requirements_content:
            return jsonify({'error': 'Requirements content is required'}), 400
        
        # Write requirements to a temporary file
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write(requirements_content)
            temp_file = f.name
        
        try:
            # Analyze licenses from requirements file
            results = analyze_requirements_file(temp_file)
            
            # Format results for web interface
            formatted_results = []
            for result in results:
                formatted_result = {
                    'name': result.get('name', 'Unknown'),
                    'version': result.get('version', 'Unknown'),
                    'license': result.get('license', 'Unknown'),
                    'licenses': result.get('licenses', 'Unknown'),
                    'license_classification': result.get('license_classification', 'Unknown'),
                    'is_problematic': result.get('is_problematic', False),
                    'author': result.get('author', 'Unknown'),
                    'home_page': result.get('home_page', 'Unknown'),
                    'license_source': result.get('license_source', 'Unknown')
                }
                
                # Add error information if present
                if 'error' in result:
                    formatted_result['error'] = result['error']
                
                formatted_results.append(formatted_result)
            
            # Generate summary
            summary = {}
            for result in results:
                classification = result.get('license_classification', 'Unknown')
                summary[classification] = summary.get(classification, 0) + 1
            
            # Get problematic licenses
            problematic = [result for result in results if result.get('is_problematic', False)]
            
            return jsonify({
                'results': formatted_results,
                'summary': summary,
                'problematic_count': len(problematic)
            })
        finally:
            # Clean up temporary file
            os.unlink(temp_file)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
