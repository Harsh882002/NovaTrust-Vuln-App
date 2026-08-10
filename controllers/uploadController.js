/**
 * Upload Controller - Uncontrolled Memory Consumption Demo
 * OWASP Category: Insecure Design (A04:2021)
 */

// ============================================================================
// VULNERABILITY: Uncontrolled Memory Consumption (Resource Exhaustion / Buffer Allocation)
// ============================================================================
// INSECURE / VULNERABLE CODE:
// This endpoint accepts user-controlled inputs (file data string, base64 payload, or requested allocation size)
// without enforcing request payload size limits or checking available memory boundaries.
// Processing massive payloads directly in memory causes excessive heap memory consumption,
// leading to Node.js garbage collection thrashing or application crash (Out of Memory Error).
//
// WARNING: INTENTIONALLY VULNERABLE FOR TRAINING PURPOSES ONLY.
// NEVER USE THIS CODE IN A PRODUCTION ENVIRONMENT.
// ============================================================================

/**
 * Remediated Upload Endpoint (/api/upload/vulnerable)
 * Enforces strict payload size limits (2MB max) and rejects unvalidated/oversized buffer allocations.
 */
exports.vulnerableUpload = (req, res) => {
  // Enforce secure upload payload size checks to prevent memory exhaustion
  return exports.secureUpload(req, res);
};


// ============================================================================
// SECURE IMPLEMENTATION: Strict Payload Size Limits & Input Validation
// ============================================================================
// SECURE CODE:
// Enforces a strict 2MB maximum upload size limit, validates input lengths,
// rejects oversized requests with HTTP 413 (Payload Too Large), and prevents heap exhaustion.
// ============================================================================

const path = require('path');
const db = require('../database/db');
const MAX_ALLOWED_UPLOAD_BYTES = 2 * 1024 * 1024; // 2MB Limit
const ALLOWED_UPLOADS_BASE_DIR = path.resolve(__dirname, '..', 'public', 'uploads');

/**
 * Validate and Sanitize User-Controlled Upload Directory / Path
 * Prevents Directory Traversal (OWASP A01: Broken Access Control) by ensuring
 * all resolved storage paths remain strictly inside the authorized uploads base directory.
 */
function sanitizeAndValidatePath(requestedPath) {
  if (!requestedPath || typeof requestedPath !== 'string') {
    return { valid: true, safePath: ALLOWED_UPLOADS_BASE_DIR };
  }

  // 1. Detect null byte injection
  if (requestedPath.includes('\0') || requestedPath.includes('%00')) {
    return { valid: false, error: 'Null byte injection detected in upload directory parameter.' };
  }

  // 2. Resolve target path against the authorized base directory
  const resolvedTarget = path.resolve(ALLOWED_UPLOADS_BASE_DIR, requestedPath);

  // 3. Strict prefix check to prevent directory escape via ../ or absolute paths
  if (!resolvedTarget.startsWith(ALLOWED_UPLOADS_BASE_DIR)) {
    return { 
      valid: false, 
      error: 'Security Violation: Path Traversal Attempt Blocked. Destination must remain within authorized upload directory.' 
    };
  }

  return { valid: true, safePath: resolvedTarget };
}

/**
 * Secure Upload Endpoint (/api/upload/secure)
 * Enforces strict 2MB upload limits, validates input lengths, and logs oversized file attempts.
 */
exports.secureUpload = (req, res) => {
  try {
    const allocateMB = parseInt(req.body ? req.body.allocateMB : 0, 10);
    const contentLength = parseInt(req.headers['content-length'], 10);
    const targetFolder = req.body ? (req.body.targetPathOverride || req.body.uploadDirectory) : null;

    // 1. Validate custom upload directory parameter if supplied
    if (targetFolder) {
      const pathValidation = sanitizeAndValidatePath(targetFolder);
      if (!pathValidation.valid) {
        const logMsg = `[SECURITY AUDIT - DIRECTORY TRAVERSAL REJECTED] Path: "${targetFolder}" | Action: REJECTED (HTTP 403)`;
        db.run('INSERT INTO logs (message) VALUES (?)', [logMsg]);

        return res.status(403).json({
          status: 'error',
          error: 'Forbidden - Path Traversal Blocked',
          message: pathValidation.error
        });
      }
    }

    // 2. Check requested memory allocation size
    if (!isNaN(allocateMB) && allocateMB * 1024 * 1024 > MAX_ALLOWED_UPLOAD_BYTES) {
      const logMsg = `[SECURITY AUDIT - OVERSIZED PAYLOAD] Requested memory allocation (${allocateMB}MB) exceeds 2MB limit. Action: REJECTED (HTTP 413)`;
      db.run('INSERT INTO logs (message) VALUES (?)', [logMsg]);

      return res.status(413).json({
        status: 'error',
        error: 'Payload Too Large',
        message: `Security Violation: Requested memory allocation of ${allocateMB}MB exceeds the 2MB size limit.`
      });
    }

    // 3. Check Content-Length header if present
    if (!isNaN(contentLength) && contentLength > MAX_ALLOWED_UPLOAD_BYTES) {
      const logMsg = `[SECURITY AUDIT - OVERSIZED PAYLOAD] Content-Length (${(contentLength / 1024 / 1024).toFixed(2)}MB) exceeds 2MB limit. Action: REJECTED (HTTP 413)`;
      db.run('INSERT INTO logs (message) VALUES (?)', [logMsg]);

      return res.status(413).json({
        status: 'error',
        error: 'Payload Too Large',
        message: 'Security Violation: Payload size exceeds the maximum allowed 2MB limit.'
      });
    }

    const fileData = req.body ? req.body.fileData : null;

    if (!fileData) {
      return res.status(400).json({
        status: 'error',
        message: 'Bad Request: "fileData" payload is required.'
      });
    }

    // 4. Enforce strict byte size check on payload string or buffer
    const payloadByteSize = Buffer.byteLength(typeof fileData === 'string' ? fileData : JSON.stringify(fileData));

    if (payloadByteSize > MAX_ALLOWED_UPLOAD_BYTES) {
      const logMsg = `[SECURITY AUDIT - OVERSIZED PAYLOAD] File payload size (${(payloadByteSize / 1024 / 1024).toFixed(2)}MB) exceeds 2MB limit. Action: REJECTED (HTTP 413)`;
      db.run('INSERT INTO logs (message) VALUES (?)', [logMsg]);

      return res.status(413).json({
        status: 'error',
        error: 'Payload Too Large',
        message: 'Security Violation: Upload payload exceeds the 2MB size limit.'
      });
    }

    // Process valid file safely
    return res.status(200).json({
      status: 'success',
      message: 'File successfully uploaded and validated.',
      bytesProcessed: payloadByteSize,
      targetDirectory: 'Strictly Restricted to Authorized Uploads Base Directory',
      sizeLimitEnforced: '2MB'
    });

  } catch (err) {
    console.error('[SECURITY AUDIT LOG] Upload processing error:', err.message);
    return res.status(500).json({
      status: 'error',
      message: 'An internal server error occurred while processing the upload.'
    });
  }
};

