# VulnThree-Scan Web Interface

This directory contains the web interface for VulnThree-Scan, a Python CLI vulnerability scanner with a modern web UI.

## Features

- Scan individual Python packages for vulnerabilities
- Scan packages from requirements.txt content
- Visual display of vulnerabilities with severity indicators
- Responsive design using Bootstrap 5

## Installation

1. Install the required dependencies:

```bash
pip install -r requirements.txt
```

This will install Flask and Flask-CORS which are required for the web interface.

## Running the Web Interface

1. Start the Flask development server:

```bash
python web/app.py
```

2. Open your browser and navigate to `http://localhost:5000`

## API Endpoints

### Scan a Package

```
POST /api/scan
Content-Type: application/json

{
  "package": "django",
  "version": "3.2.0"  // Optional
}
```

### Scan from Requirements

```
POST /api/scan-requirements
Content-Type: application/json

{
  "requirements": "django==3.2.0\nrequests>=2.25.0\nflask"
}
```

## Directory Structure

```
web/
├── app.py              # Main Flask application
├── static/
│   └── style.css       # Custom CSS styles
└── templates/
    └── index.html      # Main HTML template
```

## Development

The web interface is built with:

- Flask (Python web framework)
- Bootstrap 5 (CSS framework)
- Vanilla JavaScript (for frontend interactions)

## Security Considerations

This web interface is intended for development and local use only. It should not be deployed to a production environment without proper security hardening, including:

- Authentication and authorization
- Input validation and sanitization
- HTTPS encryption
- Proper error handling
- Rate limiting

## Contributing

Feel free to contribute to the web interface by submitting pull requests or issues.
