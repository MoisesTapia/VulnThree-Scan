// Function to render individual license analysis result
function renderSingleLicenseResult(data) {
    const content = document.getElementById('singleLicenseResultContent');
    
    if (data.error) {
        content.innerHTML = `
            <div class="alert alert-danger" role="alert">
                <h4 class="alert-heading">Error</h4>
                <p>${escapeHtml(data.error)}</p>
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
            <h4>License Analysis for <span class="font-bold text-purple-600">${escapeHtml(data.package)}</span></h4>
            <div class="alert ${licenseClass}" role="alert">
                <h5 class="font-bold text-lg">${escapeHtml(licenseText)}</h5>
                <hr>
                <p><strong>License:</strong> ${escapeHtml(data.license || 'N/A')}</p>
                <p><strong>Classification:</strong> ${escapeHtml(data.license_classification || 'N/A')}</p>
                <p><strong>Author:</strong> ${escapeHtml(data.author || 'N/A')}</p>
                <p><strong>Home Page:</strong> <a href="${escapeHtml(data.home_page || '#')}" target="_blank" rel="noopener noreferrer">${escapeHtml(data.home_page || 'N/A')}</a></p>
                <p><strong>License Source:</strong> ${escapeHtml(data.license_source || 'N/A')}</p>
            </div>
        </div>
    `;
}

// Function to render requirements license analysis result
function renderRequirementsLicenseResult(data) {
    const content = document.getElementById('requirementsLicenseResultContent');
    
    if (data.error) {
        content.innerHTML = `
            <div class="alert alert-danger" role="alert">
                <h4 class="alert-heading">Error</h4>
                <p>${escapeHtml(data.error)}</p>
            </div>
        `;
        return;
    }
    
    // Generate summary
    let summaryHtml = '<h5>License Summary</h5>';
    summaryHtml += '<ul>';
    for (const [classification, count] of Object.entries(data.summary || {})) {
        summaryHtml += `<li>${escapeHtml(classification)}: ${parseInt(count, 10)}</li>`;
    }
    summaryHtml += '</ul>';
    
    // Generate results for each package
    let resultsHtml = '<h5>Details by Package</h5>';
    (data.results || []).forEach(result => {
        const isProblematic = result.is_problematic || false;
        const licenseClass = isProblematic ? 'alert-danger' : 'alert-success';
        
        resultsHtml += `
            <div class="alert ${licenseClass}" role="alert">
                <h6 class="font-bold text-lg">${escapeHtml(result.name)} ${result.version ? `(${escapeHtml(result.version)})` : ''}</h6>
                <p><strong>License:</strong> ${escapeHtml(result.license || 'N/A')}</p>
                <p><strong>Classification:</strong> ${escapeHtml(result.license_classification || 'N/A')}</p>
                <p><strong>Author:</strong> ${escapeHtml(result.author || 'N/A')}</p>
                <p><strong>Home Page:</strong> <a href="${escapeHtml(result.home_page || '#')}" target="_blank" rel="noopener noreferrer">${escapeHtml(result.home_page || 'N/A')}</a></p>
                <p><strong>License Source:</strong> ${escapeHtml(result.license_source || 'N/A')}</p>
            </div>
        `;
    });
    
    content.innerHTML = `
        <div class="result-section">
            <h4>Requirements.txt License Analysis</h4>
            ${summaryHtml}
            ${data.problematic_count > 0 ? `<div class="bg-yellow-100 border-l-4 border-yellow-500 text-yellow-800 p-4 rounded"><strong>Problematic Licenses Found:</strong> ${parseInt(data.problematic_count, 10)}</div>` : ''}
            ${resultsHtml}
        </div>
    `;
}

// Function to handle individual license analysis form submission
async function handleSingleLicenseSubmit(e) {
    e.preventDefault();
    
    const packageName = document.getElementById('licensePackageName').value.trim();
    const packageVersion = document.getElementById('licensePackageVersion').value.trim();
    
    if (!packageName) {
        alert('Please enter the package name');
        return;
    }
    
    // Show loading indicator
    document.getElementById('loadingIndicator').classList.remove('d-none');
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
        document.getElementById('loadingIndicator').classList.add('d-none');
    }
}

// Function to handle requirements license analysis form submission
async function handleRequirementsLicenseSubmit(e) {
    e.preventDefault();
    
    const requirementsContent = document.getElementById('licenseRequirementsContent').value.trim();
    
    if (!requirementsContent) {
        alert('Please enter the requirements.txt content');
        return;
    }
    
    // Show loading indicator
    document.getElementById('loadingIndicator').classList.remove('d-none');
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
        document.getElementById('loadingIndicator').classList.add('d-none');
    }
}

// Exportar funciones para uso global
window.licenseAnalyzer = {
    renderSingleLicenseResult,
    renderRequirementsLicenseResult,
    handleSingleLicenseSubmit,
    handleRequirementsLicenseSubmit
};
