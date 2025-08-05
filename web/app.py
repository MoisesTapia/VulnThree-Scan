from flask import Flask, render_template, request, jsonify, send_from_directory, redirect, url_for, session, flash
from flask_cors import CORS
import sys
import os

# Add the parent directory to the path so we can import core modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.scanner import get_resolved_dependency_tree, scan_from_requirements, _scan_from_requirements_internal
from core.vulnerability_scanner import scan_multiple_libraries
from core.multi_db_formatter import mostrar_resultados_detallados
from web.db import Database

app = Flask(__name__, static_folder='static', template_folder='templates')
CORS(app)  # Enable CORS for all routes
app.secret_key = 'your-secret-key-change-this-in-production'  # Add a secret key for session management

db = Database()

@app.route('/')
def index():
    """Serve the main page"""
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if db.verify_user(username, password):
            session['username'] = username
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('username', None)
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

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
