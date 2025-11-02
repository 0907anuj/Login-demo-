// routes/auth.js
const express = require('express');
const router = express.Router();
const { body, validationResult } = require('express-validator');
const User = require('../models/User');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const dotenv = require('dotenv');
dotenv.config();

const createToken = (user) => {
  return jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '1h' });
};

// ---- REGISTER ----
router.post(
  '/register',
  [
    body('email').isEmail().withMessage('Valid email required'),
    body('password').isLength({ min: 6 }).withMessage('Password min 6 chars'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    try {
      const { email, password, role } = req.body;
let user = await User.findOne({ email });
if (user) return res.status(400).json({ message: 'Email already registered' });

// For simplicity, only allow "admin" role manually if passed in body and no admin exists
const existingAdmin = await User.findOne({ role: 'admin' });
const userRole = (!existingAdmin && role === 'admin') ? 'admin' : 'user';

user = new User({ email, password, role: userRole });
await user.save();

      const token = createToken(user);
      res.status(201).json({ token, email: user.email });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

// ---- LOGIN ----
router.post(
  '/login',
  [
    body('email').isEmail().withMessage('Valid email required'),
    body('password').exists().withMessage('Password required'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    try {
      const { email, password } = req.body;
      const user = await User.findOne({ email });
      if (!user) return res.status(400).json({ message: 'Invalid credentials' });
      const isMatch = await user.matchPassword(password);
      if (!isMatch) return res.status(400).json({ message: 'Invalid credentials' });
      const token = createToken(user);
      res.json({ token, email: user.email });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

// ---- FORGOT PASSWORD ----
router.post(
  '/forgot-password',
  [body('email').isEmail().withMessage('Valid email required')],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    try {
      const { email } = req.body;
      const user = await User.findOne({ email });

      // security: respond same message even if user not found
      if (!user) {
        return res.json({ message: 'If this email exists, a reset link has been sent' });
      }

      // generate token and save hash to DB
      const resetToken = crypto.randomBytes(20).toString('hex');
      const resetTokenHash = crypto.createHash('sha256').update(resetToken).digest('hex');
      user.resetPasswordToken = resetTokenHash;
      user.resetPasswordExpires = Date.now() + 3600000; // 1 hour
      await user.save();

      // prepare transporter: use SMTP from env OR create test account
      let transporter;
      if (process.env.SMTP_HOST && process.env.SMTP_USER) {
        transporter = nodemailer.createTransport({
          host: process.env.SMTP_HOST,
          port: process.env.SMTP_PORT || 587,
          auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
        });
      } else {
        // create test account (Ethereal) for local dev
        const testAccount = await nodemailer.createTestAccount();
        transporter = nodemailer.createTransport({
          host: 'smtp.ethereal.email',
          port: 587,
          auth: { user: testAccount.user, pass: testAccount.pass }
        });
      }

      // Link goes to frontend reset page which will submit new password to the API
      const resetUrl = `http://localhost:${process.env.PORT || 5000}/reset.html?token=${resetToken}`;

      const mailOptions = {
        from: `"No Reply" <no-reply@example.com>`,
        to: user.email,
        subject: 'Password Reset',
        html: `<p>You requested a password reset. Click the link to reset:</p>
               <p><a href="${resetUrl}">${resetUrl}</a></p>
               <p>If you didn't request this, ignore.</p>`
      };

      const info = await transporter.sendMail(mailOptions);

      // if using test account, nodemailer provides a preview URL
      if (!process.env.SMTP_HOST) {
        console.log('Preview URL: %s', nodemailer.getTestMessageUrl(info));
      }

      res.json({ message: 'If this email exists, a reset link has been sent' });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

// ---- RESET PASSWORD ----
router.put(
  '/reset-password/:resetToken',
  [
    body('password').isLength({ min: 6 }).withMessage('Password min 6 chars'),
    body('confirmPassword').custom((value, { req }) => {
      if (value !== req.body.password) throw new Error('Passwords do not match');
      return true;
    })
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    try {
      const { resetToken } = req.params;
      const hashed = crypto.createHash('sha256').update(resetToken).digest('hex');

      const user = await User.findOne({
        resetPasswordToken: hashed,
        resetPasswordExpires: { $gt: Date.now() }
      });

      if (!user) return res.status(400).json({ message: 'Token invalid or expired' });

      user.password = req.body.password;
      user.resetPasswordToken = undefined;
      user.resetPasswordExpires = undefined;
      await user.save();

      res.json({ message: 'Password reset successful' });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

module.exports = router;
