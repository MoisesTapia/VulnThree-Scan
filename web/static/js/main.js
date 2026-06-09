// HTML escape utility to prevent DOM-based XSS
function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    const s = String(str);
    const div = document.createElement('div');
    div.appendChild(document.createTextNode(s));
    return div.innerHTML;
}

// Make it globally available
window.escapeHtml = escapeHtml;

// Function to clear results
function clearResults() {
    console.log('Clearing results...');
    document.getElementById('singleScanResultContent').innerHTML = '';
    document.getElementById('requirementsResultContent').innerHTML = '';
    document.getElementById('singleLicenseResultContent').innerHTML = '';
    document.getElementById('requirementsLicenseResultContent').innerHTML = '';
    document.getElementById('packageName').value = '';
    document.getElementById('packageVersion').value = '';
    document.getElementById('requirementsContent').value = '';
    document.getElementById('licensePackageName').value = '';
    document.getElementById('licensePackageVersion').value = '';
    document.getElementById('licenseRequirementsContent').value = '';
    console.log('Results cleared');
}

// Wait for the DOM to be loaded
document.addEventListener('DOMContentLoaded', function() {
    // Register event listeners for vulnerability forms
    const singleScanForm = document.getElementById('singleScanForm');
    if (singleScanForm) {
        singleScanForm.addEventListener('submit', window.vulnerabilityScanner.handleSingleScanSubmit);
    }
    
    const requirementsScanForm = document.getElementById('requirementsScanForm');
    if (requirementsScanForm) {
        requirementsScanForm.addEventListener('submit', window.vulnerabilityScanner.handleRequirementsScanSubmit);
    }
    
    // Register event listeners for license forms
    const singleLicenseForm = document.getElementById('singleLicenseForm');
    if (singleLicenseForm) {
        singleLicenseForm.addEventListener('submit', window.licenseAnalyzer.handleSingleLicenseSubmit);
    }
    
    const requirementsLicenseForm = document.getElementById('requirementsLicenseForm');
    if (requirementsLicenseForm) {
        requirementsLicenseForm.addEventListener('submit', window.licenseAnalyzer.handleRequirementsLicenseSubmit);
    }
    
    // Register event listener to clear results
    const clearResultsButton = document.getElementById('clearResults');
    if (clearResultsButton) {
        clearResultsButton.addEventListener('click', clearResults);
    }
});

// Exportar funciones para uso global
window.mainApp = {
    clearResults
};
