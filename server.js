/**
 * AD Self-Service Password Reset (AD-SSPR)
 * Mahajak Group - Internal Tool
 *
 * Flow:
 *  1. POST /api/identify    -> user submits username or email, system detects which
 *                              looks up user in AD, sends OTP to registered email
 *  2. POST /api/verify-otp  -> user submits OTP + new password, system verifies OTP
 *                              and resets password in AD via PowerShell script
 */

'use strict';

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { execFile } = require('child_process');

const express = require('express');
const helmet = require('helmet');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const nodemailer = require('nodemailer');

// ---------------------------------------------------------------------------
// Config loading: prefer process.env (set via PowerShell $env: or NSSM),
// fall back to .env file (dotenv). This mirrors the pattern that proved
// stable in the previous SSPR deployment.
// ---------------------------------------------------------------------------
require('dotenv').config({ quiet: true });

const CONFIG = {
  PORT: process.env.PORT || 805,
  AD_URL: process.env.AD_URL,
  AD_BASE_DN: process.env.AD_BASE_DN,
  AD_USERNAME: process.env.AD_USERNAME,
  AD_PASSWORD: process.env.AD_PASSWORD,
  AD_DOMAIN: process.env.AD_DOMAIN,
  // Cross-site mirror (e.g. NANA <-> RAM): same person, separate unrelated
  // AD forests. When set, identify/reset checks both sides and keeps them
  // in sync; when absent, behaves exactly like a single-site deployment.
  REMOTE_AD_URL: process.env.REMOTE_AD_URL,
  REMOTE_AD_BASE_DN: process.env.REMOTE_AD_BASE_DN,
  REMOTE_AD_USERNAME: process.env.REMOTE_AD_USERNAME,
  REMOTE_AD_PASSWORD: process.env.REMOTE_AD_PASSWORD,
  SSPR_OU_NAME: process.env.SSPR_OU_NAME || 'OU=SSPR User',
  SMTP_HOST: process.env.SMTP_HOST,
  SMTP_PORT: process.env.SMTP_PORT || 587,
  SMTP_USER: process.env.SMTP_USER,
  SMTP_PASSWORD: process.env.SMTP_PASSWORD,
  COMPANY_NAME: process.env.COMPANY_NAME || 'Mahajak Group',
  ALLOWED_REDIRECT_HOSTS: process.env.ALLOWED_REDIRECT_HOSTS,
  DEFAULT_FALLBACK_REDIRECT_URL: process.env.DEFAULT_FALLBACK_REDIRECT_URL || 'http://172.15.0.1:1000/',
};

// Fail fast if critical config missing
const REQUIRED_KEYS = ['AD_URL', 'AD_BASE_DN', 'AD_USERNAME', 'AD_PASSWORD', 'SMTP_USER', 'SMTP_PASSWORD'];
for (const key of REQUIRED_KEYS) {
  if (!CONFIG[key]) {
    console.error(`[FATAL] Missing required config: ${key}. Check .env or environment variables.`);
    process.exit(1);
  }
}

const LOCAL_AD = {
  adUrl: CONFIG.AD_URL,
  baseDn: CONFIG.AD_BASE_DN,
  bindUser: CONFIG.AD_USERNAME,
  bindPassword: CONFIG.AD_PASSWORD,
};

const REMOTE_AD_ENABLED = !!(CONFIG.REMOTE_AD_URL && CONFIG.REMOTE_AD_BASE_DN && CONFIG.REMOTE_AD_USERNAME && CONFIG.REMOTE_AD_PASSWORD);
const REMOTE_AD = REMOTE_AD_ENABLED ? {
  adUrl: CONFIG.REMOTE_AD_URL,
  baseDn: CONFIG.REMOTE_AD_BASE_DN,
  bindUser: CONFIG.REMOTE_AD_USERNAME,
  bindPassword: CONFIG.REMOTE_AD_PASSWORD,
} : null;

if (REMOTE_AD_ENABLED) {
  console.log('[CROSS-SITE] Remote AD mirror enabled:', CONFIG.REMOTE_AD_URL);
} else {
  console.log('[CROSS-SITE] Remote AD mirror not configured — single-site mode.');
}

function parseRedirectHosts(rawHosts) {
  const map = {};
  if (!rawHosts) return map;
  const parts = String(rawHosts).split(',');
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx !== -1) {
      const host = trimmed.slice(0, eqIdx).trim();
      const url = trimmed.slice(eqIdx + 1).trim();
      if (host && url) {
        map[host] = url;
      }
    }
  }
  return map;
}

// ---------------------------------------------------------------------------
// App setup
// ---------------------------------------------------------------------------
const app = express();
app.set('trust proxy', 1);
app.use(express.json());

// Helmet with CSP disabled (required for frontend to function correctly,
// per prior deployment findings)
app.use(helmet({ contentSecurityPolicy: false }));

// Dynamic config endpoint for frontend multi-site redirect whitelist
app.get('/config.js', (req, res) => {
  const configPayload = {
    allowedRedirectHosts: parseRedirectHosts(CONFIG.ALLOWED_REDIRECT_HOSTS),
    defaultFallbackRedirectUrl: CONFIG.DEFAULT_FALLBACK_REDIRECT_URL,
  };
  res.type('application/javascript');
  res.send(`window.__SSPR_CONFIG__ = ${JSON.stringify(configPayload)};`);
});

// Rate limiting: protect identify + verify endpoints against brute force
//
// express-rate-limit's default keyGenerator validates req.ip as a bare IP and
// throws when it isn't one. Behind the IIS/ARR reverse proxy in front of this
// app, the forwarded client address for IPv6 loopback arrives as
// "[::1]:PORT" (bracketed, with port) instead of a bare IP, which fails that
// validation on every request. Strip the port/brackets ourselves instead of
// relying on the library's default.
function rateLimitKey(req) {
  const raw = req.ip || req.socket.remoteAddress || '';
  const bracketed = raw.match(/^\[(.+)\]:\d+$/);
  const ipv4WithPort = raw.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d+$/);
  const cleaned = bracketed ? bracketed[1] : (ipv4WithPort ? ipv4WithPort[1] : raw);
  // ipKeyGenerator() collapses IPv6 addresses to a /64 prefix so rotating
  // privacy-extension addresses within the same subnet can't bypass limits.
  return ipKeyGenerator(cleaned);
}

const identifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: rateLimitKey,
  message: { success: false, message: 'มีการร้องขอมากเกินไป กรุณาลองใหม่ภายหลัง' },
});

const verifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: rateLimitKey,
  message: { success: false, message: 'มีการร้องขอมากเกินไป กรุณาลองใหม่ภายหลัง' },
});

app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// In-memory OTP store: { key -> { otp, samAccountName, email, expiresAt, attempts } }
// key is the normalized identifier the user submitted (lowercased)
// ---------------------------------------------------------------------------
const otpStore = new Map();
const OTP_TTL_MS = 5 * 60 * 1000; // 5 minutes
const OTP_MAX_ATTEMPTS = 5;

function generateOtp() {
  return crypto.randomInt(100000, 999999).toString();
}

function cleanupExpiredOtps() {
  const now = Date.now();
  for (const [key, entry] of otpStore.entries()) {
    if (entry.expiresAt < now) otpStore.delete(key);
  }
}
setInterval(cleanupExpiredOtps, 60 * 1000).unref();

// ---------------------------------------------------------------------------
// Input normalization: username only (email input is rejected upstream,
// but re-checked here too in case this endpoint is called directly)
// ---------------------------------------------------------------------------
function normalizeUsername(input) {
  const trimmed = String(input || '').trim();
  const looksLikeEmail = /@/.test(trimmed);
  return { value: trimmed, looksLikeEmail };
}

// ---------------------------------------------------------------------------
// AD lookup + reset via PowerShell (scripts/ad-lookup.ps1, scripts/reset-password.ps1)
// Scripts are called with -ExecutionPolicy Bypass, per prior findings that
// Node-invoked PowerShell requires this to avoid policy errors.
// ---------------------------------------------------------------------------
function runPowerShellScript(scriptPath, args) {
  return new Promise((resolve, reject) => {
    const psArgs = [
      '-NoLogo',
      '-NoProfile',
      '-NonInteractive',
      '-ExecutionPolicy', 'Bypass',
      '-File', scriptPath,
      ...args,
    ];
    // 60s, not 20s: under concurrent load, PowerShell + RSAT AD-module
    // startup cost queues badly on low-vCPU hosts (measured ~90s avg / 114s
    // max per lookup at 50 concurrent requests on a 2-vCPU VM) — a short
    // timeout turns slow-but-successful lookups into false failures.
    execFile('powershell.exe', psArgs, { timeout: 60000 }, (error, stdout, stderr) => {
      if (error) {
        return reject(new Error(stderr || error.message));
      }
      try {
        const parsed = JSON.parse(stdout.trim());
        return resolve(parsed);
      } catch (e) {
        // Fallback: extract the last {...} JSON object from stdout,
        // in case a warning/log line leaked into stdout ahead of it.
        const match = stdout.match(/\{[\s\S]*\}/);
        if (match) {
          try {
            const parsed = JSON.parse(match[0]);
            return resolve(parsed);
          } catch (e2) {
            // fall through to rejection below
          }
        }
        reject(new Error(`Invalid script output: ${stdout} ${stderr}`));
      }
    });
  });
}

function lookupAdUserOn(identifier, ad) {
  const scriptPath = path.join(__dirname, 'scripts', 'ad-lookup.ps1');
  return runPowerShellScript(scriptPath, [
    '-Identifier', identifier,
    '-AdUrl', ad.adUrl,
    '-BaseDn', ad.baseDn,
    '-BindUser', ad.bindUser,
    '-BindPassword', ad.bindPassword,
  ]);
}

function resetAdPasswordOn(samAccountName, newPassword, ad) {
  const scriptPath = path.join(__dirname, 'scripts', 'reset-password.ps1');
  return runPowerShellScript(scriptPath, [
    '-SamAccountName', samAccountName,
    '-NewPassword', newPassword,
    '-AdUrl', ad.adUrl,
    '-BaseDn', ad.baseDn,
    '-BindUser', ad.bindUser,
    '-BindPassword', ad.bindPassword,
  ]);
}

// Creates the mirror account on `ad` (the side that was missing it), copying
// display name/email from the side that already has it, with the password
// the user just chose. Idempotent — safe to call if the mirror already
// exists (e.g. a retry after a partial failure).
function provisionMirrorUser({ samAccountName, password, displayName, email, ad }) {
  const scriptPath = path.join(__dirname, 'scripts', 'provision-mirror-user.ps1');
  const args = [
    '-SamAccountName', samAccountName,
    '-Password', password,
    '-AdUrl', ad.adUrl,
    '-BaseDn', ad.baseDn,
    '-BindUser', ad.bindUser,
    '-BindPassword', ad.bindPassword,
    '-OuName', CONFIG.SSPR_OU_NAME,
  ];
  if (displayName) args.push('-DisplayName', displayName);
  if (email) args.push('-Email', email);
  return runPowerShellScript(scriptPath, args);
}

// ---------------------------------------------------------------------------
// Mailer
// ---------------------------------------------------------------------------
// Pooled + rate-limited: without this, nodemailer opens a brand-new SMTP
// connection to Gmail per email, and a burst of concurrent OTP requests
// (e.g. many users resetting around the same time) can hit Gmail's
// concurrent-connection throttling and start failing/bouncing.
const transporter = nodemailer.createTransport({
  host: CONFIG.SMTP_HOST,
  port: Number(CONFIG.SMTP_PORT),
  secure: Number(CONFIG.SMTP_PORT) === 465,
  auth: {
    user: CONFIG.SMTP_USER,
    pass: CONFIG.SMTP_PASSWORD,
  },
  connectionTimeout: 5000, // 5s connection timeout
  greetingTimeout: 5000,   // 5s greeting timeout
  socketTimeout: 10000,    // 10s socket activity timeout
  pool: true,
  maxConnections: 5,
  maxMessages: 100,
  rateDelta: 1000,
  rateLimit: 5, // at most 5 messages/sec across the pool
});

// Verify SMTP connection at startup (non-blocking diagnostic check)
transporter.verify((error) => {
  if (error) {
    console.warn('[SMTP WARNING] SMTP connection check failed:', error.message);
  } else {
    console.log('[SMTP] SMTP connection verified successfully.');
  }
});

async function sendOtpEmail(toEmail, displayName, otp, maxRetries = 3) {
  const safeName = displayName || '';
  const textContent = `สวัสดีคุณ ${safeName},\n\nคุณได้ทำการร้องขอรีเซ็ตรหัสผ่านบัญชี ${CONFIG.COMPANY_NAME}\nกรุณาใช้รหัส OTP ด้านล่างเพื่อยืนยันตัวตน:\n\n${otp}\n\nรหัสนี้จะหมดอายุภายใน 5 นาที\nหากคุณไม่ได้ร้องขอการรีเซ็ตนี้ กรุณาละเว้นอีเมลฉบับนี้ หรือติดต่อฝ่าย IT (${CONFIG.COMPANY_NAME})`;

  const htmlContent = `<!DOCTYPE html>
<html lang="th">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>รหัส OTP สำหรับรีเซ็ตรหัสผ่าน</title>
</head>
<body style="margin: 0; padding: 24px 12px; font-family: 'Sarabun', Arial, Tahoma, sans-serif; background-color: #F8FAFC; -webkit-font-smoothing: antialiased;">
  <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="max-width: 500px; margin: 0 auto; background-color: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 12px; box-shadow: 0 4px 12px rgba(0, 0, 0, 0.05); overflow: hidden;">
    <tr>
      <td style="padding: 32px 28px 24px; text-align: left;">
        <h2 style="margin: 0 0 16px; font-size: 20px; font-weight: 700; color: #2563EB; line-height: 1.4;">รีเซ็ตรหัสผ่านบัญชี ${CONFIG.COMPANY_NAME}</h2>
        <p style="margin: 0 0 12px; font-size: 15px; color: #1E293B; line-height: 1.6;">สวัสดีคุณ <strong>${safeName}</strong>,</p>
        <p style="margin: 0 0 20px; font-size: 14px; color: #475569; line-height: 1.6;">คุณได้ทำการร้องขอรีเซ็ตรหัสผ่าน กรุณาใช้รหัส OTP ด้านล่างนี้เพื่อยืนยันตัวตนในระบบ:</p>
        
        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="margin: 20px 0;">
          <tr>
            <td align="center" style="background-color: #EFF4FF; border: 2px dashed #2563EB; border-radius: 10px; padding: 18px;">
              <span style="font-size: 36px; font-weight: 700; color: #2563EB; letter-spacing: 8px; font-family: 'Courier New', Courier, monospace; display: block;">${otp}</span>
            </td>
          </tr>
        </table>

        <p style="margin: 16px 0 0; font-size: 13px; color: #D97706; font-weight: 600; text-align: center;">⏱️ รหัสนี้จะหมดอายุภายใน 5 นาที</p>
      </td>
    </tr>
    <tr>
      <td style="padding: 16px 28px 24px; background-color: #F8FAFC; border-top: 1px solid #F1F5F9; text-align: left;">
        <p style="margin: 0; font-size: 12px; color: #94A3B8; line-height: 1.5;">หากคุณไม่ได้ทำการร้องขอรีเซ็ตรหัสผ่าน กรุณาละเว้นอีเมลฉบับนี้ หรือติดต่อฝ่ายสนับสนุนไอที (CM-IT)</p>
      </td>
    </tr>
  </table>
</body>
</html>`;

  const mailOptions = {
    from: `"${CONFIG.COMPANY_NAME} IT Support" <${CONFIG.SMTP_USER}>`,
    to: toEmail,
    subject: `[${CONFIG.COMPANY_NAME}] รหัส OTP สำหรับรีเซ็ตรหัสผ่าน`,
    text: textContent,
    html: htmlContent,
    encoding: 'utf-8',
    headers: {
      'X-Mailer': 'Mahajak-AD-SSPR',
    },
  };

  let lastError;
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      const info = await transporter.sendMail(mailOptions);
      if (attempt > 1) {
        console.log(`[SMTP] Email sent successfully on retry attempt ${attempt}/${maxRetries} to ${toEmail} (MessageId: ${info.messageId})`);
      }
      return info;
    } catch (err) {
      lastError = err;
      console.warn(`[SMTP WARNING] Failed to send email to ${toEmail} (Attempt ${attempt}/${maxRetries}): ${err.message}`);
      if (attempt < maxRetries) {
        const delayMs = attempt * 1500; // 1.5s on first retry, 3.0s on second retry
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  }
  throw lastError;
}

// ---------------------------------------------------------------------------
// Audit logging
// ---------------------------------------------------------------------------
const LOG_DIR = path.join(__dirname, 'logs');
if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });

function auditLog(event) {
  const line = JSON.stringify({
    timestamp: new Date().toISOString(),
    ...event,
  }) + '\n';
  const logFile = path.join(LOG_DIR, `audit-${new Date().toISOString().slice(0, 10)}.log`);
  fs.appendFile(logFile, line, (err) => {
    if (err) console.error('[audit log error]', err);
  });
}

function getClientIp(req) {
  return req.ip || req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress;
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// Step 1: identify user + send OTP
app.post('/api/identify', identifyLimiter, async (req, res) => {
  const { identifier } = req.body;
  const clientIp = getClientIp(req);

  if (!identifier || !String(identifier).trim()) {
    return res.status(400).json({ success: false, message: 'กรุณากรอกชื่อผู้ใช้งาน' });
  }

  const { value, looksLikeEmail } = normalizeUsername(identifier);
  const genericResponse = {
    success: true,
    message: 'ระบบได้ส่งรหัส OTP ไปยังอีเมลที่ลงทะเบียนไว้แล้ว รบกวนตรวจสอบรหัส OTP ที่อีเมลของท่าน',
  };

  if (looksLikeEmail) {
    // Username-only policy: reject email-style input outright rather than
    // attempting a lookup, and don't reveal any account state either way.
    auditLog({ action: 'identify', input: value, result: 'rejected_email_input', ip: clientIp });
    return res.status(400).json({ success: false, message: 'กรุณากรอกเฉพาะชื่อผู้ใช้งาน (Username) เท่านั้น' });
  }

  try {
    const [localResult, remoteResult] = await Promise.all([
      lookupAdUserOn(value, LOCAL_AD),
      REMOTE_AD_ENABLED ? lookupAdUserOn(value, REMOTE_AD) : Promise.resolve({ found: false }),
    ]);

    const localFound = !!(localResult && localResult.found && localResult.email);
    const remoteFound = !!(remoteResult && remoteResult.found && remoteResult.email);

    auditLog({
      action: 'identify',
      input: value,
      foundLocal: localFound,
      foundRemote: remoteFound,
      ip: clientIp,
    });

    if (!localFound && !remoteFound) {
      // Do not reveal whether the account exists
      return res.json(genericResponse);
    }

    // Prefer the local record for OTP delivery/display when both exist;
    // otherwise use whichever side actually has the account.
    const primary = localFound ? localResult : remoteResult;

    const otp = generateOtp();
    const key = value.toLowerCase();
    otpStore.set(key, {
      otp,
      local: localFound ? { found: true, samAccountName: localResult.samAccountName, email: localResult.email, displayName: localResult.displayName } : { found: false },
      remote: remoteFound ? { found: true, samAccountName: remoteResult.samAccountName, email: remoteResult.email, displayName: remoteResult.displayName } : { found: false },
      expiresAt: Date.now() + OTP_TTL_MS,
      attempts: 0,
    });

    await sendOtpEmail(primary.email, primary.displayName, otp);

    return res.json(genericResponse);
  } catch (err) {
    console.error('[identify error]', err.message);
    auditLog({ action: 'identify', input: value, error: err.message, ip: clientIp });
    // Still return generic response to avoid leaking system state
    return res.json(genericResponse);
  }
});

// Step 2: verify OTP + reset password
app.post('/api/verify-otp', verifyLimiter, async (req, res) => {
  const { identifier, otp, newPassword } = req.body;
  const clientIp = getClientIp(req);

  if (!identifier || !otp || !newPassword) {
    return res.status(400).json({ success: false, message: 'ข้อมูลไม่ครบถ้วน' });
  }

  // Password policy: at least 6 chars, upper, lower, digit, special char
  // (mirrors the client-side check in app.js — enforced again here in case
  // this endpoint is called directly, bypassing the frontend)
  const PASSWORD_POLICY_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{6,}$/;
  if (!PASSWORD_POLICY_REGEX.test(String(newPassword))) {
    return res.status(400).json({
      success: false,
      message: 'รหัสผ่านของท่านไม่ตรงตามเงื่อนไขความปลอดภัย กรุณาตั้งรหัสผ่านอีกครั้ง',
    });
  }

  const key = String(identifier).trim().toLowerCase();
  const entry = otpStore.get(key);

  if (!entry) {
    auditLog({ action: 'verify-otp', input: key, result: 'no_pending_otp', ip: clientIp });
    return res.status(400).json({ success: false, message: 'รหัส OTP หมดอายุ กรุณากดส่งรหัส OTP อีกครั้ง' });
  }

  if (Date.now() > entry.expiresAt) {
    otpStore.delete(key);
    auditLog({ action: 'verify-otp', input: key, result: 'expired', ip: clientIp });
    return res.status(400).json({ success: false, message: 'รหัส OTP หมดอายุ กรุณากดส่งรหัส OTP อีกครั้ง' });
  }

  entry.attempts += 1;
  if (entry.attempts > OTP_MAX_ATTEMPTS) {
    otpStore.delete(key);
    auditLog({ action: 'verify-otp', input: key, result: 'too_many_attempts', ip: clientIp });
    return res.status(429).json({ success: false, message: 'กรอกรหัส OTP ผิดหลายครั้งเกินไป กรุณาเริ่มใหม่' });
  }

  if (String(otp).trim() !== entry.otp) {
    auditLog({ action: 'verify-otp', input: key, result: 'wrong_otp', ip: clientIp });
    return res.status(400).json({ success: false, message: 'ท่านกรอกรหัส OTP ไม่ถูกต้อง' });
  }

  otpStore.delete(key);

  // Local side: reset if the account already exists there, otherwise
  // provision a mirror (copying attrs from whichever side does have it).
  const sourceForLocal = entry.remote && entry.remote.found ? entry.remote : entry.local;
  const localAction = entry.local.found
    ? resetAdPasswordOn(entry.local.samAccountName, newPassword, LOCAL_AD).then((r) => ({ side: 'local', op: 'reset', samAccountName: entry.local.samAccountName, result: r }))
    : provisionMirrorUser({
        samAccountName: sourceForLocal.samAccountName,
        password: newPassword,
        displayName: sourceForLocal.displayName,
        email: sourceForLocal.email,
        ad: LOCAL_AD,
      }).then((r) => ({ side: 'local', op: 'provision', samAccountName: sourceForLocal.samAccountName, result: r }));

  // Remote side (only if configured for cross-site mirroring): same logic,
  // mirrored.
  let remoteAction = Promise.resolve(null);
  if (REMOTE_AD_ENABLED) {
    const sourceForRemote = entry.local.found ? entry.local : entry.remote;
    remoteAction = entry.remote.found
      ? resetAdPasswordOn(entry.remote.samAccountName, newPassword, REMOTE_AD).then((r) => ({ side: 'remote', op: 'reset', samAccountName: entry.remote.samAccountName, result: r }))
      : provisionMirrorUser({
          samAccountName: sourceForRemote.samAccountName,
          password: newPassword,
          displayName: sourceForRemote.displayName,
          email: sourceForRemote.email,
          ad: REMOTE_AD,
        }).then((r) => ({ side: 'remote', op: 'provision', samAccountName: sourceForRemote.samAccountName, result: r }));
  }

  const [localOutcome, remoteOutcome] = await Promise.allSettled([localAction, remoteAction]);

  function logOutcome(outcome) {
    if (outcome.status === 'rejected') {
      auditLog({ action: 'reset-password', result: 'error', detail: outcome.reason && outcome.reason.message, ip: clientIp });
      return false;
    }
    if (!outcome.value) return true; // remote not configured — nothing to log
    const { side, op, samAccountName, result } = outcome.value;
    auditLog({
      action: 'reset-password',
      side,
      op,
      samAccountName,
      result: result && result.success ? 'success' : 'failed',
      detail: result && result.message,
      ip: clientIp,
    });
    return !!(result && result.success);
  }

  const localOk = logOutcome(localOutcome);
  logOutcome(remoteOutcome); // best-effort — don't fail the user's own request over the remote side

  if (!localOk) {
    return res.status(500).json({ success: false, message: 'ไม่สามารถรีเซ็ตรหัสผ่านได้ กรุณาติดต่อฝ่าย IT' });
  }

  return res.json({ success: true, message: 'รีเซ็ตรหัสผ่านสำเร็จ' });
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

// Reporting endpoint: basic aggregate from today's audit log (async non-blocking)
app.get('/api/report/today', async (req, res) => {
  const logFile = path.join(LOG_DIR, `audit-${new Date().toISOString().slice(0, 10)}.log`);
  try {
    const content = await fs.promises.readFile(logFile, 'utf-8');
    const lines = content.trim().split('\n').filter(Boolean);
    const entries = lines.map((l) => {
      try { return JSON.parse(l); } catch { return null; }
    }).filter(Boolean);

    const totalResets = entries.filter((e) => e.action === 'reset-password' && e.result === 'success').length;
    const totalIdentifyRequests = entries.filter((e) => e.action === 'identify').length;

    return res.json({
      date: new Date().toISOString().slice(0, 10),
      totalResets,
      totalIdentifyRequests,
    });
  } catch (err) {
    return res.json({ date: new Date().toISOString().slice(0, 10), totalResets: 0, totalIdentifyRequests: 0 });
  }
});

const server = app.listen(CONFIG.PORT, () => {
  console.log(`AD-SSPR server running on port ${CONFIG.PORT}`);
});

function gracefulShutdown(signal) {
  console.log(`[SHUTDOWN] Received ${signal}, closing server gracefully...`);
  server.close(() => {
    console.log('[SHUTDOWN] HTTP server closed.');
    process.exit(0);
  });
  setTimeout(() => {
    console.error('[SHUTDOWN] Forced shutdown due to timeout.');
    process.exit(1);
  }, 5000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
