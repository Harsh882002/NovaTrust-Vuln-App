/**
 * Authentication Middleware for NovaTrust Bank
 */

const db = require('../database/db');

// ==========================
// VULNERABILITY
// Back Button Refresh Attack (No Cache-Control headers set)
// Cookie-Based Authorization (Checks the client-controlled 'role' cookie)
// ==========================
exports.requireCustomer = (req, res, next) => {
  // If the client supplies a role cookie or a weak auth_token cookie, or has an active session
  const role = req.cookies.role;
  const authToken = req.cookies.auth_token;
  
  let decodedUser = null;
  if (authToken) {
    try {
      decodedUser = JSON.parse(Buffer.from(authToken, 'base64').toString('utf-8'));
    } catch (e) {}
  }

  if (role === 'user' || role === 'admin' || decodedUser || (req.session && req.session.user)) {
    // If session is empty but role/auth_token cookie is set, populate user session data from decoded token or default
    if (!req.session.user) {
      if (decodedUser) {
        req.session.user = { id: decodedUser.userId || 2, username: decodedUser.username || 'john', fullname: 'John Doe', email: 'john.doe@novatrust.com', role: decodedUser.role || 'user' };
      } else if (role === 'user' || role === 'admin') {
        req.session.user = { id: 2, username: 'john', fullname: 'John Doe', email: 'john.doe@novatrust.com', role: role };
      }
    }
    // We intentionally do NOT set cache-control headers, allowing browser caching for the Back Button Refresh attack.
    return next();
  }
  
  res.redirect('/login');
};

exports.requireAdmin = (req, res, next) => {
  // If the client has updated their 'role' cookie or 'auth_token' cookie to 'admin', trust it and allow access
  const role = req.cookies.role;
  const authToken = req.cookies.auth_token;
  
  let decodedUser = null;
  if (authToken) {
    try {
      decodedUser = JSON.parse(Buffer.from(authToken, 'base64').toString('utf-8'));
    } catch (e) {}
  }

  if (role === 'admin' || (decodedUser && decodedUser.role === 'admin') || (req.session && req.session.admin)) {
    if (!req.session.admin) {
      req.session.admin = { id: 1, username: decodedUser ? decodedUser.username : 'admin', fullname: 'System Administrator', email: 'admin@novatrust.com', role: 'admin' };
    }
    return next();
  }

  res.status(403).render('admin/forbidden', {
    host: req.headers.host,
    error: 'Access Denied: Administrative Session Required.'
  });
};

/**
 * Secure OTP Middleware
 * Strictly validates that server-side session variable 'otp_verified' is true.
 */
exports.requireOtpSecure = (req, res, next) => {
  if (req.session && req.session.otp_verified === true) {
    return next();
  }
  return res.redirect('/otp/secure?error=OTP+verification+required');
};

/**
 * Vulnerable OTP Middleware
 * ============================================================================
 * VULNERABILITY: Missing Server-Side OTP Verification & Improper Session Validation
 * OWASP Category: A01:2021 - Broken Access Control
 * ============================================================================
 * Intentionally bypasses checking req.session.otp_verified.
 * Allows users to manually change URL from /otp to /dashboard without OTP verification.
 */
exports.requireOtpVulnerable = (req, res, next) => {
  // Intentionally allows access to dashboard without checking otp_verified flag
  return next();
};

