/**
 * Git Controller - Version Control Directory Protection Demonstration
 * OWASP Category: Software and Data Integrity Failures (A08:2021)
 */

const path = require('path');
const fs = require('fs');

// ============================================================================
// VULNERABILITY EXPLANATION: Exposed .git Directory
// ============================================================================
// In the training environment, server.js configures express.static to intentionally
// serve /.git/ files with dotfiles: 'allow'. This exposes source code repositories,
// commit history, configurations, and branch details to unauthenticated remote users.
// ============================================================================

// ============================================================================
// SECURE IMPLEMENTATION: Version Control Blocking Middleware & Endpoint
// ============================================================================
// SECURE CODE:
// Rejects all requests attempting to access hidden version control directories (.git, .svn, .hg)
// with HTTP 403 Forbidden and logs security alerts.
// ============================================================================

/**
 * Express middleware to block access to VCS directories (.git, .svn, etc.)
 */
exports.protectGitMiddleware = (req, res, next) => {
  const reqPath = req.path.toLowerCase();
  
  if (reqPath.startsWith('/.git') || reqPath.includes('/.git/') || reqPath.startsWith('/.svn') || reqPath.startsWith('/.hg')) {
    console.warn(`[SECURITY ALERT] Blocked unauthorized attempt to access VCS directory: ${req.ip} -> ${req.originalUrl}`);
    return res.status(403).json({
      status: 'error',
      message: 'Access Denied: Version control system files (.git) are protected and inaccessible.'
    });
  }

  next();
};

/**
 * Secure VCS Status / Demonstration Endpoint (/api/git/secure)
 */
exports.secureGit = (req, res) => {
  return res.status(403).json({
    status: 'error',
    message: 'Access Denied: Version control system directories (.git) are protected by secure configuration.'
  });
};
