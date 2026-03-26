// static/script.js - COMPLETE FIXED VERSION
// Global state
let currentUser = null;
let charts = {};

// DOM Elements
document.addEventListener('DOMContentLoaded', () => {
    initializeNavigation();
    initializeEventListeners();
    checkAuth();
    loadDashboardData();
});

// Navigation
function initializeNavigation() {
    const navItems = document.querySelectorAll('.nav-links li');
    const views = document.querySelectorAll('.tool-view');
    
    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const tool = item.dataset.tool;
            
            // Update active state
            navItems.forEach(nav => nav.classList.remove('active'));
            item.classList.add('active');
            
            // Show selected view
            views.forEach(view => view.classList.remove('active'));
            document.getElementById(`${tool}-view`).classList.add('active');
            
            // Update title
            document.getElementById('current-tool-title').textContent = 
                item.querySelector('span').textContent;
            
            // Load tool-specific data if needed
            loadToolData(tool);
        });
    });
}

// Check authentication
function checkAuth() {
    fetch('/api/check-auth', {
        credentials: 'include'  // ADDED THIS
    })
        .then(response => response.json())
        .then(data => {
            console.log('Auth check:', data);
            if (!data.authenticated) {
                showAuthModal();
            }
        })
        .catch(() => showAuthModal());
}

// Show authentication required modal
function showAuthModal() {
    const modal = document.getElementById('auth-required-modal');
    if (modal) {
        modal.classList.remove('hidden');
    } else {
        window.location.href = '/login';
    }
}

// Load dashboard data
function loadDashboardData() {
    loadAnalyticsData();
    loadRecentCVEs();
}

// Load tool-specific data
function loadToolData(tool) {
    switch(tool) {
        case 'analytics':
            loadAnalyticsData();
            break;
        case 'cve-feed':
            loadCVEFeed();
            break;
    }
}

// Initialize event listeners
function initializeEventListeners() {
    // IP Intelligence
    document.getElementById('analyze-ip-btn')?.addEventListener('click', analyzeIP);
    
    // Port Scanner
    document.getElementById('scan-ports-btn')?.addEventListener('click', scanPorts);
    
    // Password Analyzer
    document.getElementById('analyze-password-btn')?.addEventListener('click', analyzePassword);
    document.getElementById('password-input')?.addEventListener('input', realTimePasswordAnalysis);
    
    // CVE Feed
    document.getElementById('refresh-cve-btn')?.addEventListener('click', loadCVEFeed);
    document.getElementById('severity-filter')?.addEventListener('change', loadCVEFeed);
}

// IP Intelligence
async function analyzeIP() {
    const ipInput = document.getElementById('ip-input');
    const ip = ipInput.value.trim();
    
    if (!ip) {
        showError('Please enter an IP address');
        return;
    }
    
    try {
        showLoading('ip-result');
        
        const response = await fetch('/api/ip-intel', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            credentials: 'include',  // KEEP THIS
            body: JSON.stringify({ ip_address: ip })
        });
        
        const data = await response.json();
        
        if (response.ok && data.success) {
            displayIPResult(data);
        } else {
            showError(data.error || 'Failed to analyze IP');
        }
    } catch (error) {
        console.error('IP Intel error:', error);
        showError('Network error. Please try again.');
    } finally {
        hideLoading('ip-result');
    }
}

function displayIPResult(data) {
    const resultDiv = document.getElementById('ip-result');
    resultDiv.classList.remove('hidden');
    
    document.getElementById('analyzed-ip').textContent = data.ip;
    document.getElementById('ip-location').textContent = 
        `${data.city || 'Unknown'}, ${data.region || 'Unknown'}, ${data.country || 'Unknown'}`;
    document.getElementById('ip-isp').textContent = data.isp || 'Unknown';
    document.getElementById('ip-asn').textContent = data.asn || 'Unknown';
    document.getElementById('ip-timezone').textContent = data.timezone || 'Unknown';
    document.getElementById('map-coordinates').textContent = 
        data.latitude && data.longitude ? 
        `Lat: ${data.latitude}, Long: ${data.longitude}` : 
        'Location not available';
    
    // Update risk badge
    const riskBadge = document.getElementById('risk-level-badge');
    riskBadge.textContent = `${data.risk_level} Risk`;
    riskBadge.className = `risk-badge ${data.risk_level.toLowerCase()}`;
    
    // Update risk meter
    document.getElementById('risk-meter-fill').style.width = `${data.risk_score}%`;
    
    // Update risk factors
    const riskFactorsDiv = document.getElementById('risk-factors');
    riskFactorsDiv.innerHTML = '';
    data.risk_factors.forEach(factor => {
        const factorEl = document.createElement('span');
        factorEl.className = 'risk-factor';
        factorEl.textContent = factor;
        riskFactorsDiv.appendChild(factorEl);
    });
}

// Port Scanner
async function scanPorts() {
    const targetInput = document.getElementById('port-target');
    const target = targetInput.value.trim();
    
    if (!target) {
        showError('Please enter a target IP address');
        return;
    }
    
    // Show progress
    document.getElementById('scan-progress').classList.remove('hidden');
    document.getElementById('scan-results').classList.add('hidden');
    
    try {
        const response = await fetch('/api/port-scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            credentials: 'include',  // KEEP THIS
            body: JSON.stringify({ target })
        });
        
        const data = await response.json();
        
        if (response.ok && data.success) {
            displayPortResults(data);
        } else {
            showError(data.error || 'Failed to scan ports');
        }
    } catch (error) {
        console.error('Port scan error:', error);
        showError('Network error. Please try again.');
    } finally {
        document.getElementById('scan-progress').classList.add('hidden');
    }
}

function displayPortResults(data) {
    document.getElementById('scan-results').classList.remove('hidden');
    document.getElementById('scanned-target').textContent = data.target;
    document.getElementById('open-ports-count').textContent = data.open_ports_count;
    document.getElementById('port-risk-score').textContent = data.risk_score;
    
    const tbody = document.getElementById('port-results-body');
    tbody.innerHTML = '';
    
    data.results.forEach(result => {
        const row = document.createElement('tr');
        
        const statusClass = result.status === 'Open' ? 'status-open' : 'status-closed';
        
        row.innerHTML = `
            <td>${result.port}</td>
            <td>${result.service}</td>
            <td class="${statusClass}">${result.status}</td>
            <td>${result.banner || '-'}</td>
        `;
        
        tbody.appendChild(row);
    });
}

// Password Analyzer
// Password Analyzer - FIXED VERSION
async function analyzePassword() {
    const passwordInput = document.getElementById('password-input');
    const password = passwordInput.value;
    
    if (!password) {
        showError('Please enter a password');
        return;
    }
    
    try {
        const response = await fetch('/api/password-strength', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            credentials: 'include',
            body: JSON.stringify({ password })
        });
        
        // Check if response is OK before trying to parse JSON
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        
        if (data.success) {
            displayPasswordResult(data);
        } else {
            // Only show error if the API explicitly returns success: false
            showError(data.error || 'Failed to analyze password');
        }
    } catch (error) {
        console.error('Password analysis error:', error);
        // Don't show error popup for every keystroke - only log to console
        console.log('Password analysis in progress...');
    }
}

function realTimePasswordAnalysis() {
    const password = document.getElementById('password-input').value;
    if (password.length > 0) {
        // Use a debounce to avoid too many requests
        clearTimeout(window.passwordTimer);
        window.passwordTimer = setTimeout(() => {
            analyzePassword();
        }, 500); // Wait 500ms after user stops typing
    } else {
        // Hide results when password is empty
        document.getElementById('password-result').classList.add('hidden');
    }
}

function displayPasswordResult(data) {
    const resultDiv = document.getElementById('password-result');
    if (resultDiv) {
        resultDiv.classList.remove('hidden');
    }
    
    // Update strength meter
    const strengthFill = document.getElementById('strength-fill');
    let strengthPercentage = 0;
    
    switch(data.strength) {
        case 'Very Weak':
            strengthPercentage = 20;
            break;
        case 'Weak':
            strengthPercentage = 40;
            break;
        case 'Medium':
            strengthPercentage = 60;
            break;
        case 'Strong':
            strengthPercentage = 85;
            break;
        default:
            strengthPercentage = 0;
    }
    
    if (strengthFill) {
        strengthFill.style.width = `${strengthPercentage}%`;
        strengthFill.style.backgroundColor = data.color;
    }
    
    const strengthLabel = document.getElementById('strength-label');
    if (strengthLabel) {
        strengthLabel.textContent = data.strength;
    }
    
    // Update entropy
    const entropyValue = document.getElementById('entropy-value');
    if (entropyValue) {
        entropyValue.textContent = data.entropy;
    }
    
    // Update criteria
    updateCriterion('length', data.password_length >= 8);
    updateCriterion('upper', data.has_upper);
    updateCriterion('lower', data.has_lower);
    updateCriterion('numbers', data.has_numbers);
    updateCriterion('special', data.has_special);
    
    // Update suggestions
    const suggestionsBox = document.getElementById('suggestions-box');
    const suggestionsList = document.getElementById('suggestions-list');
    
    if (suggestionsList) {
        suggestionsList.innerHTML = '';
        
        if (data.suggestions && data.suggestions.length > 0) {
            if (suggestionsBox) {
                suggestionsBox.classList.remove('hidden');
            }
            data.suggestions.forEach(suggestion => {
                const li = document.createElement('li');
                li.textContent = suggestion;
                suggestionsList.appendChild(li);
            });
        } else {
            if (suggestionsBox) {
                suggestionsBox.classList.add('hidden');
            }
        }
    }
}

function updateCriterion(id, isValid) {
    const element = document.getElementById(`criterion-${id}`);
    if (!element) return;
    
    const icon = element.querySelector('i');
    if (!icon) return;
    
    if (isValid) {
        icon.className = 'fas fa-check-circle';
        icon.style.color = 'var(--success)';
        element.classList.add('valid');
        element.classList.remove('invalid');
    } else {
        icon.className = 'fas fa-times-circle';
        icon.style.color = 'var(--text-secondary)';
        element.classList.add('invalid');
        element.classList.remove('valid');
    }
}

// CVE Feed - UPDATED VERSION
async function loadCVEFeed() {
    const severity = document.getElementById('severity-filter').value;
    const container = document.getElementById('cve-feed-container');
    const loading = document.getElementById('cve-loading');
    
    loading.classList.remove('hidden');
    container.innerHTML = '';
    
    try {
        const response = await fetch(`/api/cve-feed?severity=${severity}`, {
            credentials: 'include'
        });
        
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        console.log('CVE Feed response:', data);
        
        if (data.success) {
            // Show warning if using demo data
            if (data.warning) {
                showWarning(data.warning);
            }
            displayCVEFeed(data.cves);
        } else {
            container.innerHTML = `<p class="no-data">${data.message || 'Failed to load CVE feed'}</p>`;
        }
    } catch (error) {
        console.error('CVE feed error:', error);
        container.innerHTML = '<p class="no-data">Network error. Please try again.</p>';
    } finally {
        loading.classList.add('hidden');
    }
}

function displayCVEFeed(cves) {
    const container = document.getElementById('cve-feed-container');
    container.innerHTML = '';
    
    if (cves.length === 0) {
        container.innerHTML = '<p class="no-data">No CVEs found</p>';
        return;
    }
    
    cves.forEach(cve => {
        const card = document.createElement('div');
        card.className = 'cve-card';
        
        const severityClass = `severity-${cve.severity.toLowerCase()}`;
        
        card.innerHTML = `
            <div class="cve-header">
                <span class="cve-id">${cve.id}</span>
                <span class="cve-severity ${severityClass}">${cve.severity}</span>
            </div>
            <div class="cve-description">${cve.description.substring(0, 200)}${cve.description.length > 200 ? '...' : ''}</div>
            <div class="cve-meta">
                <span><i class="fas fa-star"></i> CVSS: ${cve.cvss_score}</span>
                <span><i class="fas fa-calendar"></i> ${new Date(cve.published).toLocaleDateString()}</span>
            </div>
        `;
        
        container.appendChild(card);
    });
}

function loadRecentCVEs() {
    // Load 5 most recent CVEs for dashboard
    fetch('/api/cve-feed?limit=5', {
        credentials: 'include'  // ADDED THIS
    })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                displayRecentCVEs(data.cves.slice(0, 5));
            }
        })
        .catch(error => console.error('Error loading recent CVEs:', error));
}

function displayRecentCVEs(cves) {
    const container = document.getElementById('recent-threats');
    if (!container) return;
    
    container.innerHTML = '';
    
    cves.forEach(cve => {
        const item = document.createElement('div');
        item.className = 'activity-item';
        
        item.innerHTML = `
            <div class="activity-icon ${cve.severity.toLowerCase()}">
                <i class="fas fa-bug"></i>
            </div>
            <div class="activity-details">
                <h4>${cve.id}</h4>
                <p>${cve.description.substring(0, 100)}...</p>
            </div>
            <div class="activity-time">${new Date(cve.published).toLocaleDateString()}</div>
        `;
        
        container.appendChild(item);
    });
}

// Analytics
// Analytics - UPDATED VERSION
async function loadAnalyticsData() {
    console.log('Loading analytics data...');
    
    try {
        const response = await fetch('/api/analytics-data', {
            credentials: 'include'
        });
        
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        console.log('Analytics data received:', data);
        
        if (data.success) {
            updateCharts(data);
            updateStats(data);
            updateAttackVectors(data);
        } else {
            console.error('Failed to load analytics:', data.error);
        }
    } catch (error) {
        console.error('Failed to load analytics:', error);
        // Show error message on the analytics panel
        const container = document.querySelector('.analytics-grid');
        if (container) {
            container.innerHTML = '<div class="error-message">Failed to load analytics data. Please try again.</div>';
        }
    }
}

function updateCharts(data) {
    console.log('Updating charts with data:', data);
    
    // Ensure chart containers exist
    if (!document.getElementById('analytics-severity-chart') || 
        !document.getElementById('analytics-ports-chart') || 
        !document.getElementById('risk-trend-chart')) {
        console.warn('Chart containers not found');
        return;
    }
    
    // Severity distribution chart
    const severityCtx = document.getElementById('analytics-severity-chart')?.getContext('2d');
    if (severityCtx) {
        // Destroy existing chart if it exists
        if (charts.severity) {
            charts.severity.destroy();
        }
        
        const severityData = data.severity_distribution || {
            'Critical': 0,
            'High': 0,
            'Medium': 0,
            'Low': 0,
            'Unknown': 0
        };
        
        charts.severity = new Chart(severityCtx, {
            type: 'doughnut',
            data: {
                labels: Object.keys(severityData),
                datasets: [{
                    data: Object.values(severityData),
                    backgroundColor: [
                        '#ff4d4d',  // Critical - Red
                        '#ff6b6b',  // High - Light Red
                        '#ffaa00',  // Medium - Orange
                        '#00ff9d',  // Low - Green
                        '#a0a0a0'   // Unknown - Gray
                    ],
                    borderWidth: 0,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { 
                            color: '#e0e0e0',
                            font: { size: 12 }
                        }
                    },
                    tooltip: {
                        callbacks: {
                            label: function(context) {
                                return `${context.label}: ${context.raw} vulnerabilities`;
                            }
                        }
                    }
                },
                cutout: '60%'
            }
        });
    }
    
    // Ports chart
    const portsCtx = document.getElementById('analytics-ports-chart')?.getContext('2d');
    if (portsCtx) {
        if (charts.ports) {
            charts.ports.destroy();
        }
        
        const portData = data.port_analytics || {
            labels: ['FTP (21)', 'SSH (22)', 'HTTP (80)', 'HTTPS (443)', 'RDP (3389)', 'MySQL (3306)'],
            open: [15, 25, 40, 35, 10, 8]
        };
        
        charts.ports = new Chart(portsCtx, {
            type: 'bar',
            data: {
                labels: portData.labels,
                datasets: [{
                    label: 'Open Ports Detected',
                    data: portData.open,
                    backgroundColor: '#00ff9d',
                    borderRadius: 8,
                    barPercentage: 0.7
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        callbacks: {
                            label: function(context) {
                                return `${context.raw} open ports detected`;
                            }
                        }
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        grid: { color: '#2a2f35' },
                        ticks: { 
                            color: '#a0a0a0',
                            stepSize: 10
                        }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { 
                            color: '#a0a0a0',
                            maxRotation: 45,
                            minRotation: 45
                        }
                    }
                }
            }
        });
    }
    
    // Risk trend chart
    const riskCtx = document.getElementById('risk-trend-chart')?.getContext('2d');
    if (riskCtx) {
        if (charts.risk) {
            charts.risk.destroy();
        }
        
        const riskData = data.risk_trends || {
            labels: ['Week 1', 'Week 2', 'Week 3', 'Week 4', 'Week 5'],
            scores: [45, 52, 38, 47, 42]
        };
        
        charts.risk = new Chart(riskCtx, {
            type: 'line',
            data: {
                labels: riskData.labels,
                datasets: [{
                    label: 'Risk Score',
                    data: riskData.scores,
                    borderColor: '#00ff9d',
                    backgroundColor: 'rgba(0, 255, 157, 0.1)',
                    tension: 0.4,
                    fill: true,
                    pointBackgroundColor: '#00ff9d',
                    pointBorderColor: '#0a0c0f',
                    pointBorderWidth: 2,
                    pointRadius: 5,
                    pointHoverRadius: 8
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        callbacks: {
                            label: function(context) {
                                return `Risk Score: ${context.raw}`;
                            }
                        }
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        max: 100,
                        grid: { color: '#2a2f35' },
                        ticks: { 
                            color: '#a0a0a0',
                            stepSize: 20,
                            callback: function(value) {
                                return value + '%';
                            }
                        }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { color: '#a0a0a0' }
                    }
                }
            }
        });
    }
}

function updateStats(data) {
    const statsContainer = document.getElementById('security-stats');
    if (!statsContainer) return;
    
    // Calculate statistics from data
    const severityData = data.severity_distribution || {};
    const totalCVEs = Object.values(severityData).reduce((a, b) => a + b, 0);
    const criticalCVEs = severityData.Critical || 0;
    
    // Use provided stats or calculate from data
    const stats = data.stats || {
        total_scans: Math.floor(totalCVEs * 1.5) || 156,
        threats_blocked: Math.floor(criticalCVEs * 0.8) || 23,
        vulnerabilities_found: totalCVEs || 89,
        systems_protected: 12
    };
    
    statsContainer.innerHTML = `
        <div class="stat-item">
            <span class="stat-label"><i class="fas fa-shield-alt"></i> Total CVEs</span>
            <span class="stat-value">${totalCVEs}</span>
        </div>
        <div class="stat-item">
            <span class="stat-label"><i class="fas fa-exclamation-triangle"></i> Critical</span>
            <span class="stat-value">${criticalCVEs}</span>
        </div>
        <div class="stat-item">
            <span class="stat-label"><i class="fas fa-search"></i> Total Scans</span>
            <span class="stat-value">${stats.total_scans}</span>
        </div>
        <div class="stat-item">
            <span class="stat-label"><i class="fas fa-ban"></i> Threats Blocked</span>
            <span class="stat-value">${stats.threats_blocked}</span>
        </div>
        <div class="stat-item">
            <span class="stat-label"><i class="fas fa-bug"></i> Vulnerabilities</span>
            <span class="stat-value">${stats.vulnerabilities_found}</span>
        </div>
        <div class="stat-item">
            <span class="stat-label"><i class="fas fa-server"></i> Systems</span>
            <span class="stat-value">${stats.systems_protected}</span>
        </div>
    `;
}

function updateAttackVectors(data) {
    const container = document.getElementById('attack-vectors');
    if (!container) return;
    
    // Mock attack vector data (can be replaced with real data later)
    const vectors = [
        { name: 'Port Scanning', percentage: 35, icon: 'fa-network-wired', color: '#ff4d4d' },
        { name: 'Brute Force', percentage: 28, icon: 'fa-key', color: '#ffaa00' },
        { name: 'Vulnerability Exploit', percentage: 22, icon: 'fa-bug', color: '#00b8ff' },
        { name: 'Phishing', percentage: 15, icon: 'fa-fish', color: '#00ff9d' }
    ];
    
    container.innerHTML = '';
    
    vectors.forEach(vector => {
        const div = document.createElement('div');
        div.className = 'attack-vector';
        div.innerHTML = `
            <div class="vector-info">
                <span class="vector-name">
                    <i class="fas ${vector.icon}" style="color: ${vector.color}"></i>
                    ${vector.name}
                </span>
                <span class="vector-percentage">${vector.percentage}%</span>
            </div>
            <div class="progress-bar">
                <div class="progress-fill" style="width: ${vector.percentage}%; background-color: ${vector.color}"></div>
            </div>
        `;
        container.appendChild(div);
    });
}

// Utility Functions
function showLoading(elementId) {
    const element = document.getElementById(elementId);
    if (element) {
        element.classList.add('loading');
    }
}

function hideLoading(elementId) {
    const element = document.getElementById(elementId);
    if (element) {
        element.classList.remove('loading');
    }
}

function showError(message, isToast = true) {
    console.error('Error:', message);
    
    if (isToast) {
        // Create toast notification
        const toast = document.createElement('div');
        toast.className = 'error-toast';
        toast.textContent = message;
        
        // Add close button
        const closeBtn = document.createElement('span');
        closeBtn.innerHTML = '&times;';
        closeBtn.style.cssText = `
            margin-left: 15px;
            cursor: pointer;
            font-weight: bold;
            font-size: 20px;
        `;
        closeBtn.onclick = () => toast.remove();
        toast.appendChild(closeBtn);
        
        document.body.appendChild(toast);
        
        // Auto remove after 5 seconds
        setTimeout(() => {
            if (toast.parentNode) {
                toast.remove();
            }
        }, 5000);
    } else {
        // Fallback to console only
        console.warn('Suppressed error (no toast):', message);
    }
}

// Optional: Add a success toast function too
function showSuccess(message) {
    const toast = document.createElement('div');
    toast.className = 'success-toast';
    toast.textContent = message;
    
    document.body.appendChild(toast);
    
    setTimeout(() => {
        if (toast.parentNode) {
            toast.remove();
        }
    }, 3000);
}
function showWarning(message) {
    const toast = document.createElement('div');
    toast.className = 'warning-toast';
    toast.textContent = message;
    
    document.body.appendChild(toast);
    
    setTimeout(() => {
        if (toast.parentNode) {
            toast.remove();
        }
    }, 4000);
}
// Auto-refresh data
setInterval(() => {
    if (document.getElementById('cve-feed-view').classList.contains('active')) {
        loadCVEFeed();
    }
}, 300000); // Refresh every 5 minutes

setInterval(() => {
    if (document.getElementById('analytics-view').classList.contains('active')) {
        loadAnalyticsData();
    }
}, 60000); // Refresh every minute