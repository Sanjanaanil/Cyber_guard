"""
Personal Cybersecurity Dashboard
A modern Flask-based cybersecurity dashboard with multiple security tools
"""

import os
import socket
import math
import re
import requests
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv
import bcrypt
from flask_wtf.csrf import CSRFProtect
import secrets
import logging

from flask_cors import CORS

# Set up logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

# Load environment variables
load_dotenv()

# Initialize Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', secrets.token_hex(32))
app.config['WTF_CSRF_SECRET_KEY'] = os.getenv('SESSION_SECRET', secrets.token_hex(32))
app.config['SESSION_TYPE'] = 'filesystem'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)

# Initialize CORS
CORS(app, supports_credentials=True)

# Initialize extensions
csrf = CSRFProtect(app)

# Initialize limiter
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# API Keys
NVD_API_KEY = os.getenv('NVD_API_KEY')
IPINFO_API_KEY = os.getenv('IPINFO_API_KEY')

# In-memory user storage (replace with database in production)
users = {}

# Common ports for scanning
COMMON_PORTS = {
    20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'TELNET', 25: 'SMTP',
    53: 'DNS', 80: 'HTTP', 110: 'POP3', 111: 'RPCBIND', 135: 'MSRPC',
    139: 'NETBIOS-SSN', 143: 'IMAP', 443: 'HTTPS', 445: 'MICROSOFT-DS',
    993: 'IMAPS', 995: 'POP3S', 1723: 'PPTP', 3306: 'MYSQL',
    3389: 'RDP', 5432: 'POSTGRESQL', 5900: 'VNC', 6379: 'REDIS',
    8080: 'HTTP-ALT', 8443: 'HTTPS-ALT', 9200: 'ELASTICSEARCH',
    27017: 'MONGODB'
}

# Mock data functions (defined early so they can be used)
def get_mock_cve_data(severity='all'):
    """Return mock CVE data for testing when API is unavailable"""
    mock_cves = [
        {
            'id': 'CVE-2024-12345',
            'description': 'Critical vulnerability in popular software allowing remote code execution...',
            'published': '2024-01-15T00:00:00Z',
            'severity': 'Critical',
            'cvss_score': 9.8,
            'source': 'Demo Data'
        },
        {
            'id': 'CVE-2024-12346',
            'description': 'High severity SQL injection vulnerability in web application...',
            'published': '2024-01-14T00:00:00Z',
            'severity': 'High',
            'cvss_score': 8.2,
            'source': 'Demo Data'
        },
        {
            'id': 'CVE-2024-12347',
            'description': 'Medium severity cross-site scripting (XSS) vulnerability...',
            'published': '2024-01-13T00:00:00Z',
            'severity': 'Medium',
            'cvss_score': 5.4,
            'source': 'Demo Data'
        },
        {
            'id': 'CVE-2024-12348',
            'description': 'Low severity information disclosure vulnerability...',
            'published': '2024-01-12T00:00:00Z',
            'severity': 'Low',
            'cvss_score': 3.2,
            'source': 'Demo Data'
        },
        {
            'id': 'CVE-2024-12349',
            'description': 'Critical remote code execution in network service...',
            'published': '2024-01-11T00:00:00Z',
            'severity': 'Critical',
            'cvss_score': 9.2,
            'source': 'Demo Data'
        }
    ]
    
    if severity != 'all':
        filtered = [cve for cve in mock_cves if cve['severity'].lower() == severity.lower()]
        return filtered if filtered else mock_cves
    
    return mock_cves

def get_mock_severity_data():
    """Return mock severity distribution data"""
    return {
        'Critical': 12,
        'High': 28,
        'Medium': 45,
        'Low': 32,
        'Unknown': 8
    }

# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html', logged_in='user_id' in session)

@app.route('/login', methods=['GET', 'POST'])
@csrf.exempt
def login():
    """User login endpoint"""
    if request.method == 'GET':
        return render_template('login.html')
    
    try:
        data = request.get_json()
        if not data:
            return jsonify({'success': False, 'message': 'No data provided'}), 400
            
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'success': False, 'message': 'Username and password required'}), 400
        
        logger.debug(f"Login attempt for user: {username}")
        
        # Check if user exists
        if username not in users:
            logger.debug(f"User {username} not found")
            return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
        
        # Verify password
        try:
            if bcrypt.checkpw(password.encode('utf-8'), users[username].encode('utf-8')):
                session['user_id'] = username
                session.permanent = True
                logger.debug(f"User {username} logged in successfully")
                return jsonify({'success': True, 'message': 'Login successful'})
            else:
                logger.debug(f"Invalid password for user {username}")
                return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
        except Exception as e:
            logger.error(f"Password check error: {str(e)}")
            return jsonify({'success': False, 'message': 'Authentication error'}), 500
            
    except Exception as e:
        logger.error(f"Login error: {str(e)}")
        return jsonify({'success': False, 'message': f'Server error: {str(e)}'}), 500

@app.route('/register', methods=['GET', 'POST'])
@csrf.exempt
def register():
    """User registration endpoint"""
    if request.method == 'GET':
        return render_template('register.html')
    
    try:
        data = request.get_json()
        if not data:
            return jsonify({'success': False, 'message': 'No data provided'}), 400
            
        username = data.get('username')
        password = data.get('password')
        
        logger.debug(f"Registration attempt for username: {username}")
        
        # Validate input
        if not username or not password:
            logger.error("Missing username or password")
            return jsonify({'success': False, 'message': 'Username and password required'}), 400
        
        if len(username) < 3:
            return jsonify({'success': False, 'message': 'Username must be at least 3 characters'}), 400
        
        if len(password) < 8:
            return jsonify({'success': False, 'message': 'Password must be at least 8 characters'}), 400
        
        # Check if username already exists
        if username in users:
            logger.debug(f"Username {username} already exists")
            return jsonify({'success': False, 'message': 'Username already exists'}), 400
        
        # Hash password with bcrypt
        try:
            salt = bcrypt.gensalt()
            hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
            users[username] = hashed.decode('utf-8')
            logger.debug(f"User {username} registered successfully")
            
            # Log registered users (for debugging)
            logger.info(f"Total registered users: {len(users)}")
            
            return jsonify({
                'success': True, 
                'message': 'Registration successful! You can now login.'
            })
        except Exception as e:
            logger.error(f"Password hashing error: {str(e)}")
            return jsonify({'success': False, 'message': 'Error creating account'}), 500
            
    except Exception as e:
        logger.error(f"Registration error: {str(e)}")
        return jsonify({'success': False, 'message': f'Server error: {str(e)}'}), 500

@app.route('/api/check-auth', methods=['GET'])
@csrf.exempt
def check_auth():
    """Check if user is authenticated"""
    return jsonify({'authenticated': 'user_id' in session})

@app.route('/logout')
@csrf.exempt
def logout():
    """User logout endpoint"""
    session.pop('user_id', None)
    return redirect(url_for('index'))

# API Endpoints
@app.route('/api/ip-intel', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
@csrf.exempt
def ip_intelligence():
    """Get IP intelligence data"""
    data = request.get_json()
    ip_address = data.get('ip_address')
    
    if not ip_address:
        return jsonify({'error': 'IP address required'}), 400
    
    try:
        # Using ipinfo.io API
        response = requests.get(
            f'https://ipinfo.io/{ip_address}/json',
            params={'token': IPINFO_API_KEY}
        )
        
        if response.status_code == 200:
            ip_data = response.json()
            
            # Calculate risk score based on various factors
            risk_score = 0
            risk_factors = []
            
            # Check if it's a known VPN/proxy
            if ip_data.get('privacy', {}).get('vpn'):
                risk_score += 30
                risk_factors.append('VPN detected')
            
            if ip_data.get('privacy', {}).get('proxy'):
                risk_score += 20
                risk_factors.append('Proxy detected')
            
            if ip_data.get('privacy', {}).get('tor'):
                risk_score += 40
                risk_factors.append('TOR node detected')
            
            # Check hosting provider
            hosting_orgs = ['amazon', 'google', 'microsoft', 'digitalocean', 'linode']
            org = ip_data.get('org', '').lower()
            if any(host in org for host in hosting_orgs):
                risk_score += 15
                risk_factors.append('Hosting provider')
            
            # Determine risk level
            if risk_score >= 70:
                risk_level = 'High'
            elif risk_score >= 40:
                risk_level = 'Medium'
            elif risk_score >= 20:
                risk_level = 'Low'
            else:
                risk_level = 'Minimal'
            
            return jsonify({
                'success': True,
                'ip': ip_data.get('ip'),
                'country': ip_data.get('country'),
                'region': ip_data.get('region'),
                'city': ip_data.get('city'),
                'isp': ip_data.get('org'),
                'asn': ip_data.get('asn', {}).get('asn'),
                'latitude': ip_data.get('loc', '').split(',')[0] if ip_data.get('loc') else None,
                'longitude': ip_data.get('loc', '').split(',')[1] if ip_data.get('loc') else None,
                'risk_score': risk_score,
                'risk_level': risk_level,
                'risk_factors': risk_factors,
                'timezone': ip_data.get('timezone')
            })
        else:
            return jsonify({'error': 'Failed to fetch IP data'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/port-scan', methods=['POST'])
@login_required
@limiter.limit("5 per minute")
@csrf.exempt
def port_scan():
    """Scan common ports for an IP address"""
    data = request.get_json()
    target = data.get('target')
    
    if not target:
        return jsonify({'error': 'Target IP required'}), 400
    
    results = []
    
    for port, service in COMMON_PORTS.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((target, port))
            
            if result == 0:
                status = 'Open'
                # Try to get banner
                try:
                    sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
                    banner = sock.recv(1024).decode().strip()
                except:
                    banner = None
            else:
                status = 'Closed'
                banner = None
            
            sock.close()
            
            results.append({
                'port': port,
                'service': service,
                'status': status,
                'banner': banner
            })
        except:
            results.append({
                'port': port,
                'service': service,
                'status': 'Error',
                'banner': None
            })
    
    # Calculate risk based on open ports
    open_ports = [r for r in results if r['status'] == 'Open']
    risk_score = len(open_ports) * 5
    
    high_risk_ports = [21, 23, 445, 3389]  # FTP, Telnet, SMB, RDP
    for port in high_risk_ports:
        if any(r['port'] == port and r['status'] == 'Open' for r in open_ports):
            risk_score += 20
    
    return jsonify({
        'success': True,
        'target': target,
        'results': results,
        'open_ports_count': len(open_ports),
        'risk_score': min(risk_score, 100)
    })

@app.route('/api/password-strength', methods=['POST'])
@login_required
@csrf.exempt
def password_strength():
    """Analyze password strength"""
    data = request.get_json()
    password = data.get('password')
    
    if not password:
        return jsonify({'error': 'Password required'}), 400
    
    # Calculate entropy
    entropy = 0
    char_sets = 0
    
    if re.search(r'[a-z]', password):
        char_sets += 26
    if re.search(r'[A-Z]', password):
        char_sets += 26
    if re.search(r'[0-9]', password):
        char_sets += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        char_sets += 32
    
    if char_sets > 0:
        entropy = len(password) * math.log2(char_sets)
    
    # Calculate strength
    if entropy >= 60:
        strength = 'Strong'
        color = '#00ff00'
    elif entropy >= 36:
        strength = 'Medium'
        color = '#ffaa00'
    elif entropy >= 20:
        strength = 'Weak'
        color = '#ff6600'
    else:
        strength = 'Very Weak'
        color = '#ff0000'
    
    # Generate suggestions
    suggestions = []
    
    if len(password) < 8:
        suggestions.append('Use at least 8 characters')
    if not re.search(r'[A-Z]', password):
        suggestions.append('Add uppercase letters')
    if not re.search(r'[a-z]', password):
        suggestions.append('Add lowercase letters')
    if not re.search(r'[0-9]', password):
        suggestions.append('Add numbers')
    if not re.search(r'[^a-zA-Z0-9]', password):
        suggestions.append('Add special characters')
    if re.search(r'(.)\1{2,}', password):
        suggestions.append('Avoid repeated characters')
    
    return jsonify({
        'success': True,
        'password_length': len(password),
        'has_upper': bool(re.search(r'[A-Z]', password)),
        'has_lower': bool(re.search(r'[a-z]', password)),
        'has_numbers': bool(re.search(r'[0-9]', password)),
        'has_special': bool(re.search(r'[^a-zA-Z0-9]', password)),
        'entropy': round(entropy, 2),
        'strength': strength,
        'color': color,
        'suggestions': suggestions
    })

@app.route('/api/cve-feed', methods=['GET'])
@login_required
@limiter.limit("20 per minute")
@csrf.exempt
def cve_feed():
    """Fetch latest CVEs from NVD API"""
    try:
        # Get filter parameters
        severity = request.args.get('severity', 'all').lower()
        
        # Check if API key is configured
        if not NVD_API_KEY or NVD_API_KEY == 'your-nvd-api-key-here':
            logger.warning("NVD API key not configured")
            return jsonify({
                'success': True,
                'cves': get_mock_cve_data(severity),
                'total': len(get_mock_cve_data(severity)),
                'warning': 'Using demo data - Please set NVD_API_KEY in .env file'
            }), 200
        
        # NVD API endpoint
        url = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
        
        # Calculate date 30 days ago
        thirty_days_ago = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%S:000 UTC-00:00')
        
        # Parameters for the API
        params = {
            'pubStartDate': thirty_days_ago,
            'resultsPerPage': 50,
            'startIndex': 0
        }
        
        # Add API key if available
        if NVD_API_KEY:
            params['apiKey'] = NVD_API_KEY
        
        logger.debug(f"Fetching CVE data from NVD with params: {params}")
        
        # Make request with timeout
        response = requests.get(url, params=params, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            cves = []
            
            for vuln in data.get('vulnerabilities', []):
                cve = vuln['cve']
                
                # Extract metrics
                metrics = cve.get('metrics', {})
                base_score = None
                severity_level = 'Unknown'
                
                # Try different CVSS versions
                if 'cvssMetricV31' in metrics:
                    base_score = metrics['cvssMetricV31'][0].get('cvssData', {}).get('baseScore')
                elif 'cvssMetricV30' in metrics:
                    base_score = metrics['cvssMetricV30'][0].get('cvssData', {}).get('baseScore')
                elif 'cvssMetricV2' in metrics:
                    base_score = metrics['cvssMetricV2'][0].get('cvssData', {}).get('baseScore')
                
                # Determine severity based on CVSS score
                if base_score:
                    if base_score >= 9.0:
                        severity_level = 'Critical'
                    elif base_score >= 7.0:
                        severity_level = 'High'
                    elif base_score >= 4.0:
                        severity_level = 'Medium'
                    elif base_score > 0:
                        severity_level = 'Low'
                
                # Filter by severity if needed
                if severity != 'all' and severity_level.lower() != severity:
                    continue
                
                # Get description
                description = 'No description available'
                if cve.get('descriptions'):
                    for desc in cve['descriptions']:
                        if desc.get('lang') == 'en':
                            description = desc['value']
                            break
                    if not description and cve['descriptions']:
                        description = cve['descriptions'][0]['value']
                
                cves.append({
                    'id': cve['id'],
                    'description': description[:200] + '...' if len(description) > 200 else description,
                    'published': cve['published'],
                    'last_modified': cve.get('lastModified', cve['published']),
                    'severity': severity_level,
                    'cvss_score': round(base_score, 1) if base_score else 'N/A',
                    'source': 'NVD'
                })
            
            logger.info(f"Successfully fetched {len(cves)} CVEs")
            
            return jsonify({
                'success': True,
                'cves': cves[:20],  # Limit to 20 results
                'total': len(cves)
            })
        else:
            logger.error(f"NVD API error: {response.status_code}")
            # Return mock data if API fails
            return jsonify({
                'success': True,
                'cves': get_mock_cve_data(severity),
                'total': len(get_mock_cve_data(severity)),
                'warning': 'Using demo data - NVD API unavailable'
            }), 200
            
    except requests.exceptions.Timeout:
        logger.error("NVD API timeout")
        return jsonify({
            'success': True,
            'cves': get_mock_cve_data(severity),
            'warning': 'Using demo data - NVD API timeout'
        }), 200
    except requests.exceptions.ConnectionError:
        logger.error("NVD API connection error")
        return jsonify({
            'success': True,
            'cves': get_mock_cve_data(severity),
            'warning': 'Using demo data - Cannot connect to NVD'
        }), 200
    except Exception as e:
        logger.error(f"CVE feed error: {str(e)}")
        return jsonify({
            'success': True,
            'cves': get_mock_cve_data(severity),
            'warning': f'Using demo data - {str(e)}'
        }), 200

@app.route('/api/analytics-data', methods=['GET'])
@login_required
@csrf.exempt
def analytics_data():
    """Get data for security analytics panel"""
    try:
        # Try to fetch real CVE data first
        severity_distribution = {
            'Critical': 0,
            'High': 0,
            'Medium': 0,
            'Low': 0,
            'Unknown': 0
        }
        
        # Fetch CVE data for distribution if API key is available
        if NVD_API_KEY and NVD_API_KEY != 'your-nvd-api-key-here':
            url = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
            params = {
                'pubStartDate': (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%S:000 UTC-00:00'),
                'resultsPerPage': 100,
                'apiKey': NVD_API_KEY
            }
            
            try:
                response = requests.get(url, params=params, timeout=5)
                
                if response.status_code == 200:
                    data = response.json()
                    
                    for vuln in data.get('vulnerabilities', []):
                        cve = vuln['cve']
                        metrics = cve.get('metrics', {})
                        base_score = None
                        
                        if 'cvssMetricV31' in metrics:
                            base_score = metrics['cvssMetricV31'][0].get('cvssData', {}).get('baseScore')
                        elif 'cvssMetricV30' in metrics:
                            base_score = metrics['cvssMetricV30'][0].get('cvssData', {}).get('baseScore')
                        elif 'cvssMetricV2' in metrics:
                            base_score = metrics['cvssMetricV2'][0].get('cvssData', {}).get('baseScore')
                        
                        if base_score:
                            if base_score >= 9.0:
                                severity_distribution['Critical'] += 1
                            elif base_score >= 7.0:
                                severity_distribution['High'] += 1
                            elif base_score >= 4.0:
                                severity_distribution['Medium'] += 1
                            else:
                                severity_distribution['Low'] += 1
                        else:
                            severity_distribution['Unknown'] += 1
            except Exception as e:
                logger.error(f"Error fetching CVE data for analytics: {str(e)}")
                # Use mock data if API fails
                severity_distribution = get_mock_severity_data()
        else:
            # Use mock data if no API key
            severity_distribution = get_mock_severity_data()
        
        # Generate port scan data (mock data for now)
        mock_port_data = {
            'labels': ['FTP (21)', 'SSH (22)', 'HTTP (80)', 'HTTPS (443)', 'RDP (3389)', 'MySQL (3306)'],
            'open': [15, 25, 40, 35, 10, 8]
        }
        
        # Risk score trends (mock data)
        risk_trends = {
            'labels': ['Week 1', 'Week 2', 'Week 3', 'Week 4', 'Week 5'],
            'scores': [45, 52, 38, 47, 42]
        }
        
        # Additional stats
        stats = {
            'total_scans': 156,
            'threats_blocked': 23,
            'vulnerabilities_found': sum(severity_distribution.values()),
            'systems_protected': 12
        }
        
        return jsonify({
            'success': True,
            'severity_distribution': severity_distribution,
            'port_analytics': mock_port_data,
            'risk_trends': risk_trends,
            'stats': stats
        })
        
    except Exception as e:
        logger.error(f"Analytics data error: {str(e)}")
        # Return mock data even on error
        return jsonify({
            'success': True,
            'severity_distribution': get_mock_severity_data(),
            'port_analytics': {
                'labels': ['FTP (21)', 'SSH (22)', 'HTTP (80)', 'HTTPS (443)', 'RDP (3389)', 'MySQL (3306)'],
                'open': [15, 25, 40, 35, 10, 8]
            },
            'risk_trends': {
                'labels': ['Week 1', 'Week 2', 'Week 3', 'Week 4', 'Week 5'],
                'scores': [45, 52, 38, 47, 42]
            },
            'stats': {
                'total_scans': 156,
                'threats_blocked': 23,
                'vulnerabilities_found': 89,
                'systems_protected': 12
            }
        }), 200

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Resource not found'}), 404

@app.errorhandler(429)
def rate_limit_error(error):
    return jsonify({'error': 'Rate limit exceeded. Please try again later.'}), 429

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)