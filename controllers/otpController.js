const db = require('../database/db');

/**
 * Mobile OTP Controller for Security Training
 * Implements vulnerable and secure OTP authentication patterns.
 */

// Helper to generate 6-digit random numeric OTP
function generate6DigitOtp() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

// Helper to get ISO timestamp 5 minutes in the future
function get5MinuteExpiry() {
  return new Date(Date.now() + 5 * 60 * 1000).toISOString();
}

/**
 * POST /api/send-otp/vulnerable
 * Generates OTP and returns it in JSON response.
 */
exports.sendOtpVulnerable = (req, res) => {
  const mobile = req.body.mobile || '9876543210';
  const otp = generate6DigitOtp();
  const expiresAt = get5MinuteExpiry();

  db.run(
    'INSERT INTO otp_sessions (mobile, otp, expires_at, is_verified) VALUES (?, ?, ?, 0)',
    [mobile, otp, expiresAt],
    function (err) {
      if (err) {
        return res.status(500).json({ success: false, message: 'Database error storing OTP.' });
      }

      res.status(200).json({
        success: true,
        message: 'OTP generated successfully.',
        otp: otp
      });
    }
  );
};

/**
 * POST /api/verify-otp/vulnerable
 * ============================================================================
 * VULNERABILITY: Broken Authentication / OTP Validation Bypass
 * OWASP Category: A07:2021 - Identification and Authentication Failures
 * ============================================================================
 * Intentionally vulnerable endpoint for training purposes.
 * It ONLY verifies that the supplied mobile number exists.
 * DO NOT verify: OTP value, OTP expiry, OTP reuse, or is_verified status.
 */
exports.verifyOtpVulnerable = (req, res) => {
  const { mobile, otp } = req.body;

  if (!mobile) {
    return res.status(400).json({ verified: false, message: 'Mobile number is required.' });
  }

  // INTENTIONALLY VULNERABLE: Instantly approves verification without matching OTP or checking expiry
  req.session.otp_verified = true;
  req.session.mobile = mobile;

  console.log(`[VULNERABLE OTP] Verification bypassed for mobile: ${mobile} (Supplied OTP: ${otp || 'NONE'})`);

  return res.status(200).json({
    verified: true,
    message: 'OTP verified successfully.'
  });
};

/**
 * POST /api/send-otp/secure
 * Secure OTP generation with 5-minute expiry and initial unverified status.
 */
exports.sendOtpSecure = (req, res) => {
  const mobile = req.body.mobile;

  if (!mobile) {
    return res.status(400).json({ success: false, message: 'Mobile number is required.' });
  }

  const otp = generate6DigitOtp();
  const expiresAt = get5MinuteExpiry();

  db.run(
    'INSERT INTO otp_sessions (mobile, otp, expires_at, is_verified) VALUES (?, ?, ?, 0)',
    [mobile, otp, expiresAt],
    function (err) {
      if (err) {
        return res.status(500).json({ success: false, message: 'Database error generating OTP.' });
      }

      // Returned in JSON for local lab/training purposes (simulating SMS reception)
      res.status(200).json({
        success: true,
        message: 'OTP generated successfully.',
        otp: otp
      });
    }
  );
};

/**
 * POST /api/verify-otp/secure
 * Validates mobile existence, OTP match, expiration, and prevents reuse.
 */
exports.verifyOtpSecure = (req, res) => {
  const { mobile, otp } = req.body;

  if (!mobile || !otp) {
    return res.status(400).json({ verified: false, message: 'Mobile number and OTP are required.' });
  }

  db.get(
    'SELECT * FROM otp_sessions WHERE mobile = ? ORDER BY id DESC LIMIT 1',
    [mobile],
    (err, record) => {
      if (err) {
        return res.status(500).json({ verified: false, message: 'Database query error.' });
      }

      const now = new Date();
      const isExpired = record ? new Date(record.expires_at) < now : true;
      const isOtpMatch = record && record.otp === String(otp);
      const isNotReused = record && record.is_verified === 0;

      if (record && isOtpMatch && !isExpired && isNotReused) {
        // Mark OTP session as verified/used in DB
        db.run('UPDATE otp_sessions SET is_verified = 1 WHERE id = ?', [record.id], (updateErr) => {
          if (updateErr) {
            console.error('Failed to update OTP status:', updateErr);
          }
        });

        // Set server-side session flags
        req.session.otp_verified = true;
        req.session.mobile = mobile;

        return res.status(200).json({
          verified: true,
          message: 'OTP verified successfully.'
        });
      }

      // Security Control: Log failed OTP verification attempts in SQLite logs table
      const logMessage = `[SECURITY LOG] Failed OTP verification attempt for mobile: ${mobile} (OTP provided: ${otp})`;
      db.run('INSERT INTO logs (message) VALUES (?)', [logMessage]);

      return res.status(401).json({
        verified: false,
        message: 'Invalid or expired OTP.'
      });
    }
  );
};

/**
 * POST /api/send-email-otp
 * Secure Email OTP generation with 5-minute expiry.
 */
exports.sendEmailOtp = (req, res) => {
  const email = req.body.email;

  if (!email) {
    return res.status(400).json({ success: false, message: 'Email address is required.' });
  }

  const otp = generate6DigitOtp();
  const expiresAt = get5MinuteExpiry();

  db.run(
    'INSERT INTO email_otp_sessions (email, otp, expires_at, is_verified) VALUES (?, ?, ?, 0)',
    [email, otp, expiresAt],
    function (err) {
      if (err) {
        return res.status(500).json({ success: false, message: 'Database error generating Email OTP.' });
      }

      res.status(200).json({
        success: true,
        message: `Email OTP dispatched to ${email}.`,
        otp: otp
      });
    }
  );
};

/**
 * POST /api/verify-email-otp
 * Validates Email existence, OTP match, expiration, and prevents reuse.
 */
exports.verifyEmailOtp = (req, res) => {
  const { email, otp } = req.body;

  if (!email || !otp) {
    return res.status(400).json({ verified: false, message: 'Email address and OTP are required.' });
  }

  db.get(
    'SELECT * FROM email_otp_sessions WHERE email = ? ORDER BY id DESC LIMIT 1',
    [email],
    (err, record) => {
      if (err) {
        return res.status(500).json({ verified: false, message: 'Database query error.' });
      }

      const now = new Date();
      const isExpired = record ? new Date(record.expires_at) < now : true;
      const isOtpMatch = record && record.otp === String(otp);
      const isNotReused = record && record.is_verified === 0;

      if (record && isOtpMatch && !isExpired && isNotReused) {
        db.run('UPDATE email_otp_sessions SET is_verified = 1 WHERE id = ?', [record.id]);

        req.session.email_verified = true;
        req.session.email = email;

        return res.status(200).json({
          verified: true,
          message: 'Email OTP verified successfully.'
        });
      }

      const logMessage = `[SECURITY LOG] Failed Email OTP verification attempt for email: ${email}`;
      db.run('INSERT INTO logs (message) VALUES (?)', [logMessage]);

      return res.status(401).json({
        verified: false,
        message: 'Invalid or expired OTP.'
      });
    }
  );
};
