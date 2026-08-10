const express = require('express');
const router = express.Router();

const debugController = require('../controllers/debugController');
const uploadController = require('../controllers/uploadController');
const redirectController = require('../controllers/redirectController');
const gitController = require('../controllers/gitController');
const otpController = require('../controllers/otpController');
const apiController = require('../controllers/apiController');
const jwtAuthMiddleware = require('../middleware/jwtAuthMiddleware');

// ============================================================================
// 1. MOBILE OTP AUTHENTICATION MODULE ENDPOINTS (VULNERABLE VS SECURE)
// ============================================================================
router.post('/send-otp/vulnerable', otpController.sendOtpVulnerable);
router.post('/verify-otp/vulnerable', otpController.verifyOtpVulnerable);

router.post('/send-otp/secure', otpController.sendOtpSecure);
router.post('/verify-otp/secure', otpController.verifyOtpSecure);

// Email OTP Endpoints
router.post('/send-email-otp', otpController.sendEmailOtp);
router.post('/verify-email-otp', otpController.verifyEmailOtp);

// ============================================================================
// 2. JWT AUTHENTICATION & PROTECTED API ENDPOINTS
// ============================================================================

// Public Login API Endpoint
router.post('/login', apiController.postLogin);

// Intentionally Vulnerable Demonstration Endpoint (Training Only - No JWT Verification)
router.get('/user/vulnerable', apiController.getVulnerableUser);

// Protected Demonstration Endpoint (Requires JWT)
router.get('/user/secure', jwtAuthMiddleware, apiController.getSecureUser);

// Protected Banking API Endpoints (Require JWT)
router.get('/user/profile', jwtAuthMiddleware, apiController.getUserProfile);
router.get('/account-summary', jwtAuthMiddleware, apiController.getAccountSummary);
router.get('/transactions', jwtAuthMiddleware, apiController.getTransactions);
router.post('/transfer', jwtAuthMiddleware, apiController.postTransfer);
router.get('/beneficiaries', jwtAuthMiddleware, apiController.getBeneficiaries);


// ============================================================================
// 2. INSECURE ERROR HANDLING DEMO ROUTES (Stack Trace Information Disclosure)
// ============================================================================
router.get('/debug', debugController.vulnerableDebug);
router.get('/debug/vulnerable', debugController.vulnerableDebug);
router.get('/debug/secure', debugController.secureDebug);

router.get('/user', debugController.vulnerableUser);

router.get('/search', debugController.vulnerableSearch);
router.get('/search/vulnerable', debugController.vulnerableSearch);
router.get('/search/secure', debugController.secureSearch);

// ============================================================================
// 3. UNCONTROLLED MEMORY CONSUMPTION DEMO ROUTES (Resource Exhaustion)
// ============================================================================
router.post('/upload/vulnerable', uploadController.vulnerableUpload);
router.get('/upload/vulnerable', uploadController.vulnerableUpload);

router.post('/upload/secure', uploadController.secureUpload);
router.get('/upload/secure', uploadController.secureUpload);

// ============================================================================
// 4. URL REDIRECTION DEMO ROUTES (Open Redirect)
// ============================================================================
router.get('/redirect/vulnerable', redirectController.vulnerableRedirect);
router.get('/redirect/secure', redirectController.secureRedirect);

// ============================================================================
// 5. EXPOSED VCS DEMO ROUTE (.git Security)
// ============================================================================
router.get('/git/secure', gitController.secureGit);

module.exports = router;
