// Función para obtener la clase de severidad
function getSeverityClass(severity) {
    // Handle case where severity might be null or undefined
    if (!severity) return 'border-l-4 border-green-500 bg-green-50';
    
    // Convert to string if it's not already
    const severityStr = String(severity);
    
    // Extract the severity level from the string if it contains type: score format
    let severityLevel = severityStr;
    if (severityStr.includes(':')) {
        // Extract the score part
        const parts = severityStr.split(':');
        if (parts.length > 1) {
            severityLevel = parts[1].trim();
        }
    }
    
    switch(severityLevel.toLowerCase()) {
        case 'critical':
        case 'c':
            return 'border-l-4 border-red-600 bg-red-50';
        case 'high':
        case 'h':
            return 'border-l-4 border-orange-500 bg-orange-50';
        case 'medium':
        case 'm':
            return 'border-l-4 border-yellow-500 bg-yellow-50';
        case 'low':
        case 'l':
            return 'border-l-4 border-green-500 bg-green-50';
        default:
            // Try to determine severity from numerical score if present
            if (!isNaN(severityLevel)) {
                const score = parseFloat(severityLevel);
                if (score >= 9.0) return 'border-l-4 border-red-600 bg-red-50';
                if (score >= 7.0) return 'border-l-4 border-orange-500 bg-orange-50';
                if (score >= 4.0) return 'border-l-4 border-yellow-500 bg-yellow-50';
                return 'border-l-4 border-green-500 bg-green-50';
            }
            return 'border-l-4 border-green-500 bg-green-50';
    }
}

// Función para obtener la clase de badge de severidad
function getSeverityBadgeClass(severity) {
    // Handle case where severity might be null or undefined
    if (!severity) return 'bg-success';
    
    // Convert to string if it's not already
    const severityStr = String(severity);
    
    // Extract the severity level from the string if it contains type: score format
    let severityLevel = severityStr;
    if (severityStr.includes(':')) {
        // Extract the score part
        const parts = severityStr.split(':');
        if (parts.length > 1) {
            severityLevel = parts[1].trim();
        }
    }
    
    switch(severityLevel.toLowerCase()) {
        case 'critical':
        case 'c':
            return 'bg-danger';
        case 'high':
        case 'h':
            return 'bg-warning';
        case 'medium':
        case 'm':
            return 'bg-info';
        case 'low':
        case 'l':
            return 'bg-success';
        default:
            // Try to determine severity from numerical score if present
            if (!isNaN(severityLevel)) {
                const score = parseFloat(severityLevel);
                if (score >= 9.0) return 'bg-danger';
                if (score >= 7.0) return 'bg-warning';
                if (score >= 4.0) return 'bg-info';
                return 'bg-success';
            }
            return 'bg-secondary';
    }
}

// Función para renderizar una vulnerabilidad
function renderVulnerability(vuln) {
    // Extract vulnerability details
    const id = vuln.id || 'N/A';
    const title = vuln.summary || vuln.details || 'No description available';
    const description = vuln.details || vuln.summary || 'No detailed description available';
    const severity = vuln.severity || 'UNKNOWN';
    
    // Extract first reference URL if available
    let referenceUrl = '#';
    if (vuln.references && vuln.references.length > 0) {
        referenceUrl = vuln.references[0].url || '#';
    }
    
    // Get source if available
    const source = vuln.source || 'OSV';
    
    // Get severity class and badge class
    const severityClass = getSeverityClass(severity);
    const severityBadgeClass = getSeverityBadgeClass(severity);
    
    // Format severity for display
    let displaySeverity = severity;
    if (severity.includes(':')) {
        const parts = severity.split(':');
        if (parts.length > 1) {
            displaySeverity = parts[1].trim();
        }
    }
    
    return `
        <div class="card mb-4 ${severityClass}">
            <div class="p-6">
                <div class="flex justify-between items-start">
                    <div>
                        <h5 class="card-title">${id}</h5>
                        <h6 class="card-subtitle mb-2 text-muted">${title}</h6>
                        <p class="card-text">${description}</p>
                    </div>
                    <div class="d-flex flex-column align-items-end">
                        <span class="badge ${severityBadgeClass} mb-2">${displaySeverity}</span>
                        <span class="badge bg-secondary source-badge source-${source.toLowerCase()}">${source}</span>
                    </div>
                </div>
                <a href="${referenceUrl}" class="btn btn-outline-primary btn-sm" target="_blank">
                    <i class="bi bi-box-arrow-up-right"></i> More Information
                </a>
            </div>
        </div>
    `;
}

// Función para renderizar los resultados de un solo paquete
function renderSingleResult(data) {
    const content = document.getElementById('singleResultContent');
    
    if (data.error) {
        content.innerHTML = `
            <div class="alert alert-danger" role="alert">
                <h4 class="alert-heading">Error</h4>
                <p>${data.error}</p>
            </div>
        `;
        return;
    }
    
    const vulnerabilities = data.results.vulnerabilities || [];
    
    let vulnerabilitiesHtml = '';
    vulnerabilities.forEach(vuln => {
        vulnerabilitiesHtml += renderVulnerability(vuln);
    });
    
    content.innerHTML = `
        <div class="result-section">
            <h4>Results for <span class="package-name">${data.package}</span></h4>
            <p class="text-muted">Version: ${data.results.version || 'unknown'}</p>
            <p class="vulnerability-count">${vulnerabilities.length} vulnerabilities found</p>
            ${vulnerabilitiesHtml}
        </div>
    `;
}

// Función para renderizar los resultados de requirements.txt
function renderRequirementsResult(data) {
    const content = document.getElementById('requirementsResultContent');
    
    if (data.error) {
        content.innerHTML = `
            <div class="alert alert-danger" role="alert">
                <h4 class="alert-heading">Error</h4>
                <p>${data.error}</p>
            </div>
        `;
        return;
    }
    
    const results = data.results || {};
    let allResultsHtml = '';
    
    // For each package in results
    for (const [packageName, packageData] of Object.entries(results)) {
        const vulnerabilities = packageData.vulnerabilities || [];
        
        let vulnerabilitiesHtml = '';
        vulnerabilities.forEach(vuln => {
            vulnerabilitiesHtml += renderVulnerability(vuln);
        });
        
        allResultsHtml += `
            <div class="result-section">
                <h5>Results for <span class="package-name">${packageName}</span></h5>
                <p class="text-muted">Version: ${packageData.version || 'unknown'}</p>
                <p class="vulnerability-count">${vulnerabilities.length} vulnerabilities found</p>
                ${vulnerabilitiesHtml}
            </div>
        `;
    }
    
    content.innerHTML = allResultsHtml;
}

// Función para renderizar el resultado de análisis de licencia individual
function renderSingleLicenseResult(data) {
    const content = document.getElementById('singleLicenseResultContent');
    
    if (data.error) {
        content.innerHTML = `
            <div class="alert alert-danger" role="alert">
                <h4 class="alert-heading">Error</h4>
                <p>${data.error}</p>
            </div>
        `;
        return;
    }
    
    // Determine if license is problematic
    const isProblematic = data.is_problematic || false;
    const licenseClass = isProblematic ? 'alert-danger' : 'alert-success';
    const licenseText = isProblematic ? 'Problematic License' : 'Acceptable License';
    
    content.innerHTML = `
        <div class="result-section">
            <h4>License Analysis for <span class="package-name">${data.package}</span></h4>
            <div class="alert ${licenseClass}" role="alert">
                <h5 class="alert-heading">${licenseText}</h5>
                <hr>
                <p><strong>License:</strong> ${data.license || 'N/A'}</p>
                <p><strong>Classification:</strong> ${data.license_classification || 'N/A'}</p>
                <p><strong>Author:</strong> ${data.author || 'N/A'}</p>
                <p><strong>Home Page:</strong> <a href="${data.home_page}" target="_blank">${data.home_page || 'N/A'}</a></p>
                <p><strong>License Source:</strong> ${data.license_source || 'N/A'}</p>
            </div>
        </div>
    `;
}

// Función para renderizar el resultado de análisis de licencias de requirements
function renderRequirementsLicenseResult(data) {
    const content = document.getElementById('requirementsLicenseResultContent');
    
    if (data.error) {
        content.innerHTML = `
            <div class="alert alert-danger" role="alert">
                <h4 class="alert-heading">Error</h4>
                <p>${data.error}</p>
            </div>
        `;
        return;
    }
    
    // Generate summary
    let summaryHtml = '<h5>License Summary</h5>';
    summaryHtml += '<ul>';
    for (const [classification, count] of Object.entries(data.summary || {})) {
        summaryHtml += `<li>${classification}: ${count}</li>`;
    }
    summaryHtml += '</ul>';
    
    // Generate results for each package
    let resultsHtml = '<h5>Details by Package</h5>';
    (data.results || []).forEach(result => {
        const isProblematic = result.is_problematic || false;
        const licenseClass = isProblematic ? 'alert-danger' : 'alert-success';
        const licenseText = isProblematic ? 'Problematic License' : 'Acceptable License';
        
        resultsHtml += `
            <div class="alert ${licenseClass}" role="alert">
                <h6 class="alert-heading">${result.name} ${result.version ? `(${result.version})` : ''}</h6>
                <p><strong>License:</strong> ${result.license || 'N/A'}</p>
                <p><strong>Classification:</strong> ${result.license_classification || 'N/A'}</p>
                <p><strong>Author:</strong> ${result.author || 'N/A'}</p>
                <p><strong>Home Page:</strong> <a href="${result.home_page}" target="_blank">${result.home_page || 'N/A'}</a></p>
                <p><strong>License Source:</strong> ${result.license_source || 'N/A'}</p>
            </div>
        `;
    });
    
    content.innerHTML = `
        <div class="result-section">
            <h4>License Analysis of Requirements.txt</h4>
            ${summaryHtml}
            ${data.problematic_count > 0 ? `<div class="alert alert-warning"><strong>Problematic Licenses Found:</strong> ${data.problematic_count}</div>` : ''}
            ${resultsHtml}
        </div>
    `;
}

// Función para limpiar los resultados
function clearResults() {
    document.getElementById('singleResultContent').innerHTML = '';
    document.getElementById('requirementsResultContent').innerHTML = '';
    document.getElementById('singleLicenseResultContent').innerHTML = '';
    document.getElementById('requirementsLicenseResultContent').innerHTML = '';
    document.getElementById('packageName').value = '';
    document.getElementById('packageVersion').value = '';
    document.getElementById('requirementsContent').value = '';
    document.getElementById('licensePackageName').value = '';
    document.getElementById('licensePackageVersion').value = '';
    document.getElementById('licenseRequirementsContent').value = '';
}

// Función para manejar el envío del formulario de escaneo individual
document.getElementById('singleScanForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    
    const packageName = document.getElementById('packageName').value.trim();
    const packageVersion = document.getElementById('packageVersion').value.trim();
    
    if (!packageName) {
        alert('Please enter the package name');
        return;
    }
    
    // Show loading indicator
    document.getElementById('loadingIndicator').classList.remove('hidden');
    document.getElementById('singleResultContent').innerHTML = '';
    
    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                package: packageName,
                version: packageVersion || undefined
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            renderSingleResult(data);
        } else {
            renderSingleResult({error: data.error || 'Unknown error'});
        }
    } catch (error) {
        renderSingleResult({error: 'Could not connect to server: ' + error.message});
    } finally {
        // Hide loading indicator
        document.getElementById('loadingIndicator').classList.add('hidden');
    }
});

// Función para manejar el envío del formulario de requirements.txt
document.getElementById('requirementsScanForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    
    const requirementsContent = document.getElementById('requirementsContent').value.trim();
    
    if (!requirementsContent) {
        alert('Please enter the requirements.txt content');
        return;
    }
    
    // Show loading indicator
    document.getElementById('loadingIndicator').classList.remove('hidden');
    document.getElementById('requirementsResultContent').innerHTML = '';
    
    try {
        const response = await fetch('/api/scan-requirements', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                requirements: requirementsContent
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            renderRequirementsResult(data);
        } else {
            renderRequirementsResult({error: data.error || 'Unknown error'});
        }
    } catch (error) {
        renderRequirementsResult({error: 'Could not connect to server: ' + error.message});
    } finally {
        // Hide loading indicator
        document.getElementById('loadingIndicator').classList.add('hidden');
    }
});

// Función para limpiar resultados
document.getElementById('clearResults').addEventListener('click', clearResults);

// Función para manejar el envío del formulario de análisis de licencia individual
document.getElementById('singleLicenseForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    
    const packageName = document.getElementById('licensePackageName').value.trim();
    const packageVersion = document.getElementById('licensePackageVersion').value.trim();
    
    if (!packageName) {
        alert('Please enter the package name');
        return;
    }
    
    // Show loading indicator
    document.getElementById('loadingIndicator').classList.remove('hidden');
    document.getElementById('singleLicenseResultContent').innerHTML = '';
    
    try {
        const response = await fetch('/api/analyze-license', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                package: packageName,
                version: packageVersion || undefined
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            renderSingleLicenseResult(data);
        } else {
            renderSingleLicenseResult({error: data.error || 'Unknown error'});
        }
    } catch (error) {
        renderSingleLicenseResult({error: 'Could not connect to server: ' + error.message});
    } finally {
        // Hide loading indicator
        document.getElementById('loadingIndicator').classList.add('hidden');
    }
});

// Función para manejar el envío del formulario de análisis de licencias de requirements
document.getElementById('requirementsLicenseForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    
    const requirementsContent = document.getElementById('licenseRequirementsContent').value.trim();
    
    if (!requirementsContent) {
        alert('Please enter the requirements.txt content');
        return;
    }
    
    // Show loading indicator
    document.getElementById('loadingIndicator').classList.remove('hidden');
    document.getElementById('requirementsLicenseResultContent').innerHTML = '';
    
    try {
        const response = await fetch('/api/analyze-licenses-file', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                requirements: requirementsContent
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            renderRequirementsLicenseResult(data);
        } else {
            renderRequirementsLicenseResult({error: data.error || 'Unknown error'});
        }
    } catch (error) {
        renderRequirementsLicenseResult({error: 'Could not connect to server: ' + error.message});
    } finally {
        // Hide loading indicator
        document.getElementById('loadingIndicator').classList.add('hidden');
    }
});
