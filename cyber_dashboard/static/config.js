// static/config.js
const API_BASE_URL = window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1' 
    ? 'http://127.0.0.1:5000'  // Local development
    : '';  // Production (same origin)

// For debugging
console.log('API Base URL:', API_BASE_URL);
console.log('Current hostname:', window.location.hostname);