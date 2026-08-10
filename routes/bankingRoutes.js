const express = require('express');
const router = express.Router();
const bankingController = require('../controllers/bankingController');
const authMiddleware = require('../middleware/authMiddleware');

// Apply customer authentication checks to all banking paths
router.use(authMiddleware.requireCustomer);

router.get('/dashboard', bankingController.getDashboard);
router.get('/dashboard/vulnerable', authMiddleware.requireOtpVulnerable, bankingController.getDashboard);
router.get('/dashboard/secure', authMiddleware.requireOtpSecure, bankingController.getDashboard);

router.get('/account-summary', bankingController.getAccountSummary);

router.get('/transfer', bankingController.getTransfer);
router.post('/transfer', bankingController.postTransfer);

router.get('/beneficiaries', bankingController.getBeneficiaries);
router.post('/beneficiaries', bankingController.postBeneficiaries);

router.get('/statements', bankingController.getStatements);
router.get('/transactions', bankingController.getStatements); // Alias

const multer = require('multer');
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 } // 2MB Limit
});

router.get('/profile', bankingController.getProfile);
router.get('/settings', bankingController.getProfile); // Alias
router.post('/profile', bankingController.postProfile);
router.post('/profile/avatar', upload.single('avatarFile'), bankingController.postAvatarUpload);

router.get('/support', bankingController.getSupport);
router.post('/support', bankingController.postSupport);

// Race condition voucher redemption
router.post('/redeem', bankingController.postRedeemCoupon);

module.exports = router;
