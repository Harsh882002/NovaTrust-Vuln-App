const db = require('../database/db');

// ============================================================================
// VULNERABILITY: Insecure Error Handling / Stack Trace Information Disclosure
// ============================================================================
// INSECURE / VULNERABLE CODE:
// This controller intentionally omits proper exception handling (try-catch) and input validation.
// Supplying malformed or unexpected input (e.g. invalid JSON, missing required fields, or array inputs)
// causes unhandled exceptions.
// In the training environment, Express formats and exposes the full error stack trace in the HTTP response,
// disclosing error names, messages, source file paths, line numbers, and internal function names to clients.
//
// WARNING: THIS CODE IS INTENTIONALLY VULNERABLE FOR TRAINING PURPOSES ONLY.
// NEVER USE THIS CODE IN A PRODUCTION ENVIRONMENT.
// ============================================================================

/**
 * Vulnerable Debug Endpoint (/api/debug or /api/debug/vulnerable)
 * Accepts 'config' query parameter expected to be a JSON string.
 */
exports.vulnerableDebug = (req, res, next) => {
  // Intentionally omit input validation and try-catch
  const rawConfig = req.query.config;
  
  // Malformed input (e.g. ?config=invalid_json or missing parameter) triggers an unhandled exception
  // e.g., SyntaxError: Unexpected token ... or TypeError: Cannot read properties of undefined
  const configObj = JSON.parse(rawConfig);
  
  // Further operation without validation
  const debugMode = configObj.settings.debug.toUpperCase();
  
  res.json({
    status: 'success',
    config: configObj,
    debugMode: debugMode
  });
};

/**
 * Vulnerable User Endpoint (/api/user or /api/user/vulnerable)
 * Accepts 'id' query parameter.
 */
exports.vulnerableUser = (req, res, next) => {
  // Intentionally omit input validation and try-catch
  const userId = req.query.id;
  
  // If id is undefined or missing, throws TypeError: Cannot read properties of undefined (reading 'toLowerCase')
  const formattedId = userId.toLowerCase().trim();
  
  db.get('SELECT id, username, fullname, email FROM users WHERE id = ?', [formattedId], (err, row) => {
    if (err) {
      // Throw raw database exception
      throw new Error(`Database query failed: ${err.message}`);
    }
    // Accessing property on row without null check if user is not found
    const userInfo = {
      username: row.username,
      email: row.email,
      fullName: row.fullname.toUpperCase()
    };
    res.json({ status: 'success', user: userInfo });
  });
};

/**
 * Vulnerable Search Endpoint (/api/search or /api/search/vulnerable)
 * Accepts 'q' query parameter.
 */
exports.vulnerableSearch = (req, res, next) => {
  // Intentionally omit input validation and try-catch
  const query = req.query.q;
  
  // If q is missing or not a string, throws TypeError: Cannot read properties of undefined (reading 'split')
  const tags = query.split(',').map(tag => tag.trim().toLowerCase());
  
  db.all('SELECT id, username, fullname FROM users WHERE username LIKE ?', [`%${tags[0]}%`], (err, rows) => {
    if (err) {
      throw err;
    }
    res.json({ status: 'success', results: rows });
  });
};


// ============================================================================
// SECURE IMPLEMENTATION: Proper Exception Handling & Generic Error Messages
// ============================================================================
// SECURE CODE:
// Demonstrates proper input validation, try-catch exception handling, internal logging,
// and returning a generic, user-facing error message to prevent stack trace information disclosure.
// ============================================================================

/**
 * Secure Debug Endpoint (/api/debug/secure)
 */
exports.secureDebug = (req, res) => {
  try {
    const rawConfig = req.query.config;
    if (!rawConfig || typeof rawConfig !== 'string') {
      return res.status(400).json({
        status: 'error',
        message: 'Invalid input: "config" query parameter is required.'
      });
    }

    let configObj;
    try {
      configObj = JSON.parse(rawConfig);
    } catch (parseErr) {
      // Log detailed error server-side, but do not leak details to client
      console.error('[SECURITY AUDIT LOG] Debug config JSON parse error:', parseErr.message);
      return res.status(400).json({
        status: 'error',
        message: 'Invalid configuration format provided.'
      });
    }

    if (!configObj || !configObj.settings || !configObj.settings.debug) {
      return res.status(400).json({
        status: 'error',
        message: 'Missing required configuration settings.'
      });
    }

    const debugMode = String(configObj.settings.debug).toUpperCase();
    return res.json({
      status: 'success',
      config: configObj,
      debugMode: debugMode
    });

  } catch (err) {
    // Log complete error details internally for troubleshooting
    console.error('[SECURITY AUDIT LOG] Internal error in secureDebug:', err.stack);
    
    // Return sanitized, generic user-facing error message
    return res.status(500).json({
      status: 'error',
      message: 'An unexpected error occurred while processing your request. Please try again later.'
    });
  }
};

/**
 * Secure User Endpoint (/api/user/secure)
 */
exports.secureUser = (req, res) => {
  try {
    const userId = req.query.id;
    if (!userId || typeof userId !== 'string') {
      return res.status(400).json({
        status: 'error',
        message: 'Invalid or missing user ID parameter.'
      });
    }

    const formattedId = userId.toLowerCase().trim();

    db.get('SELECT id, username, fullname, email FROM users WHERE id = ?', [formattedId], (err, row) => {
      if (err) {
        console.error('[SECURITY AUDIT LOG] Database query error in secureUser:', err.stack);
        return res.status(500).json({
          status: 'error',
          message: 'An internal server error occurred while retrieving user details.'
        });
      }

      if (!row) {
        return res.status(404).json({
          status: 'error',
          message: 'User not found.'
        });
      }

      return res.json({
        status: 'success',
        user: {
          id: row.id,
          username: row.username,
          email: row.email,
          fullName: row.fullname
        }
      });
    });

  } catch (err) {
    console.error('[SECURITY AUDIT LOG] Unhandled exception in secureUser:', err.stack);
    return res.status(500).json({
      status: 'error',
      message: 'An unexpected error occurred while processing your request.'
    });
  }
};

/**
 * Secure Search Endpoint (/api/search/secure)
 */
exports.secureSearch = (req, res) => {
  try {
    const query = req.query.q;
    if (!query || typeof query !== 'string' || query.trim() === '') {
      return res.status(400).json({
        status: 'error',
        message: 'A valid search query string is required.'
      });
    }

    const searchTerms = query.split(',').map(term => term.trim()).filter(Boolean);
    if (searchTerms.length === 0) {
      return res.status(400).json({
        status: 'error',
        message: 'No search terms provided.'
      });
    }

    db.all('SELECT id, username, fullname FROM users WHERE username LIKE ?', [`%${searchTerms[0]}%`], (err, rows) => {
      if (err) {
        console.error('[SECURITY AUDIT LOG] Database error in secureSearch:', err.stack);
        return res.status(500).json({
          status: 'error',
          message: 'An internal database error occurred while performing search.'
        });
      }

      return res.json({
        status: 'success',
        results: rows || []
      });
    });

  } catch (err) {
    console.error('[SECURITY AUDIT LOG] Internal error in secureSearch:', err.stack);
    return res.status(500).json({
      status: 'error',
      message: 'An unexpected error occurred while performing search.'
    });
  }
};
