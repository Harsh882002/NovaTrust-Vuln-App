const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'novatrust-jwt-secret-key-2026-supersecret';

/**
 * JWT Authentication Middleware
 * Validates incoming Bearer token in the Authorization header
 */
function verifyJwtToken(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (!authHeader) {
    return res.status(401).json({
      error: 'Authorization token is missing.'
    });
  }

  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return res.status(401).json({
      error: 'Invalid token.'
    });
  }

  const token = parts[1];

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      if (err.name === 'TokenExpiredError') {
        return res.status(401).json({
          error: 'Token has expired.'
        });
      }
      return res.status(401).json({
        error: 'Invalid token.'
      });
    }

    req.user = decoded;
    next();
  });
}

module.exports = verifyJwtToken;
