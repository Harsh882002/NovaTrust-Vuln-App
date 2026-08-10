/**
 * Redirect Controller - URL Redirection (Open Redirect) Demo
 * OWASP Category: Unvalidated Redirects and Forwards
 */

// ============================================================================
// VULNERABILITY: URL Redirection (Open Redirect)
// ============================================================================
// INSECURE / VULNERABLE CODE:
// Accepts user-controlled URL input via the 'url' query parameter without destination validation.
// Automatically issues an HTTP 302 redirect to any external/untrusted location, enabling
// phishing attacks, credential harvesting, and OAuth token leakage.
//
// WARNING: INTENTIONALLY VULNERABLE FOR TRAINING PURPOSES ONLY.
// NEVER USE THIS CODE IN A PRODUCTION ENVIRONMENT.
// ============================================================================

/**
 * Vulnerable Redirect Endpoint (/api/redirect/vulnerable)
 * Accepts 'url' query parameter and redirects blindly.
 */
exports.vulnerableRedirect = (req, res) => {
  const targetUrl = req.query.url;

  if (!targetUrl) {
    return res.status(400).json({
      status: 'error',
      message: 'Missing "url" query parameter.'
    });
  }

  // Intentionally perform unvalidated redirect to external URL
  return res.redirect(302, targetUrl);
};

// ============================================================================
// SECURE IMPLEMENTATION: Strict URL Allowlist & Relative Path Validation
// ============================================================================
// SECURE CODE:
// Validates target redirect destinations against a strict allowlist of trusted domains
// and safe relative application paths. Rejects untrusted external destinations with HTTP 400.
// ============================================================================

const ALLOWED_DOMAINS = [
  'novatrust.com',
  'localhost',
  '127.0.0.1'
];

/**
 * Helper function to check if a URL is safe for redirection.
 */
function isSafeUrl(targetUrl) {
  if (!targetUrl || typeof targetUrl !== 'string') return false;

  const trimmed = targetUrl.trim();

  // 1. Safe relative paths (starts with single '/' but not '//' or '/\')
  if (trimmed.startsWith('/') && !trimmed.startsWith('//') && !trimmed.startsWith('/\\')) {
    return true;
  }

  // 2. Validate absolute URLs against domain allowlist
  try {
    const parsedUrl = new URL(trimmed);
    const hostname = parsedUrl.hostname.toLowerCase();

    // Check if hostname matches or is a subdomain of an allowed domain
    return ALLOWED_DOMAINS.some(domain => hostname === domain || hostname.endsWith('.' + domain));
  } catch (err) {
    // Malformed URL structure
    return false;
  }
}

/**
 * Secure Redirect Endpoint (/api/redirect/secure)
 */
exports.secureRedirect = (req, res) => {
  const targetUrl = req.query.url;

  if (!targetUrl) {
    return res.status(400).json({
      status: 'error',
      message: 'Missing "url" query parameter.'
    });
  }

  if (!isSafeUrl(targetUrl)) {
    return res.status(400).json({
      status: 'error',
      message: 'Untrusted or invalid redirect destination. Redirection blocked for security.'
    });
  }

  // Perform safe redirect to validated path/domain
  return res.redirect(302, targetUrl);
};
