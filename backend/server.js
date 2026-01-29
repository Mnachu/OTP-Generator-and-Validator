// backend/server.js
// Install required packages: npm install express nodemailer bcrypt cors dotenv

const express = require('express');
const nodemailer = require('nodemailer');
const bcrypt = require('bcrypt');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(express.json());
app.use(cors());

// In-memory OTP storage (use Redis or database in production)
const otpStore = new Map();

// Email configuration
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER, // Your Gmail address
    pass: process.env.EMAIL_APP_PASSWORD // Gmail App Password
  }
});

// Generate 6-digit OTP
function generateOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

// Send OTP email
async function sendOTPEmail(email, otp) {
  const mailOptions = {
    from: process.env.EMAIL_USER,
    to: email,
    subject: 'Your OTP Code - Secure Login',
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <style>
          body { font-family: Arial, sans-serif; background-color: #f4f4f4; padding: 20px; }
          .container { max-width: 600px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
          .header { text-align: center; margin-bottom: 30px; }
          .otp-box { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 8px; text-align: center; margin: 20px 0; }
          .otp-code { font-size: 36px; font-weight: bold; letter-spacing: 8px; margin: 10px 0; }
          .warning { background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin: 20px 0; }
          .footer { text-align: center; margin-top: 30px; color: #666; font-size: 12px; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1 style="color: #333; margin: 0;">🔐 OTP Verification</h1>
            <p style="color: #666;">Your secure login code</p>
          </div>
          
          <p>Hello,</p>
          <p>You have requested an OTP for secure authentication. Please use the code below:</p>
          
          <div class="otp-box">
            <p style="margin: 0; font-size: 14px;">Your OTP Code</p>
            <div class="otp-code">${otp}</div>
            <p style="margin: 0; font-size: 14px;">⏰ Valid for 5 minutes</p>
          </div>
          
          <div class="warning">
            <strong>⚠️ Security Notice:</strong>
            <ul style="margin: 10px 0; padding-left: 20px;">
              <li>Never share this code with anyone</li>
              <li>This code expires in 5 minutes</li>
              <li>You have 3 attempts to enter the correct code</li>
            </ul>
          </div>
          
          <p>If you didn't request this code, please ignore this email or contact support.</p>
          
          <div class="footer">
            <p>This is an automated message, please do not reply.</p>
            <p>&copy; 2025 OTP Authenticator. All rights reserved.</p>
          </div>
        </div>
      </body>
      </html>
    `
  };

  await transporter.sendMail(mailOptions);
}

// API Routes

// Generate and send OTP
app.post('/api/generate-otp', async (req, res) => {
  try {
    const { email } = req.body;

    if (!email || !email.includes('@')) {
      return res.status(400).json({
        success: false,
        message: 'Valid email address is required'
      });
    }

    // Generate OTP
    const otp = generateOTP();
    const hashedOTP = await bcrypt.hash(otp, 10);

    // Store OTP with metadata
    otpStore.set(email, {
      otp: hashedOTP,
      expiresAt: Date.now() + 5 * 60 * 1000, // 5 minutes
      attempts: 0,
      maxAttempts: 3
    });

    // Send email
    await sendOTPEmail(email, otp);

    res.json({
      success: true,
      message: 'OTP sent successfully to your email',
      expiresIn: 300000 // 5 minutes in milliseconds
    });

  } catch (error) {
    console.error('Error generating OTP:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to send OTP. Please try again.'
    });
  }
});

// Validate OTP
app.post('/api/validate-otp', async (req, res) => {
  try {
    const { email, otp } = req.body;

    if (!email || !otp) {
      return res.status(400).json({
        success: false,
        message: 'Email and OTP are required'
      });
    }

    const record = otpStore.get(email);

    if (!record) {
      return res.status(404).json({
        success: false,
        message: 'No OTP found. Please request a new one.'
      });
    }

    // Check expiration
    if (Date.now() > record.expiresAt) {
      otpStore.delete(email);
      return res.status(400).json({
        success: false,
        message: 'OTP has expired. Please request a new one.'
      });
    }

    // Check max attempts
    if (record.attempts >= record.maxAttempts) {
      otpStore.delete(email);
      return res.status(400).json({
        success: false,
        message: 'Maximum attempts exceeded. Please request a new OTP.'
      });
    }

    // Increment attempts
    record.attempts++;

    // Verify OTP
    const isValid = await bcrypt.compare(otp, record.otp);

    if (isValid) {
      otpStore.delete(email);
      return res.json({
        success: true,
        message: 'OTP validated successfully'
      });
    } else {
      const attemptsLeft = record.maxAttempts - record.attempts;
      return res.status(400).json({
        success: false,
        message: `Invalid OTP. ${attemptsLeft} attempt(s) remaining.`
      });
    }

  } catch (error) {
    console.error('Error validating OTP:', error);
    res.status(500).json({
      success: false,
      message: 'Validation failed. Please try again.'
    });
  }
});

// Cleanup expired OTPs (run every minute)
setInterval(() => {
  const now = Date.now();
  for (const [email, record] of otpStore.entries()) {
    if (now > record.expiresAt) {
      otpStore.delete(email);
      console.log(`Cleaned up expired OTP for ${email}`);
    }
  }
}, 60000);

app.listen(PORT, () => {
  console.log(`🚀 OTP Backend server running on port ${PORT}`);
  console.log(`📧 Email service configured with: ${process.env.EMAIL_USER}`);
});