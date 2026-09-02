(() => {
  'use strict';

  const formIdentify = document.getElementById('form-identify');
  const identifierInput = document.getElementById('identifier');
  const btnIdentify = document.getElementById('btn-identify');
  const statusIdentify = document.getElementById('status-identify');

  const panelVerify = document.getElementById('panel-verify');
  const formVerify = document.getElementById('form-verify');
  const otpInput = document.getElementById('otp');
  const newPasswordInput = document.getElementById('new-password');
  const confirmPasswordInput = document.getElementById('confirm-password');
  const btnVerify = document.getElementById('btn-verify');
  const btnResend = document.getElementById('btn-resend');
  const statusVerify = document.getElementById('status-verify');

  const panelIdentify = document.getElementById('panel-identify');
  const panelSuccess = document.getElementById('panel-success');
  const redirectCountdownEl = document.getElementById('redirect-countdown');

  const togglePasswordBtn = document.getElementById('toggle-password');
  const toggleConfirmPasswordBtn = document.getElementById('toggle-confirm-password');

  // Redirect destination after a successful reset (Internet auth / FortiGate
  // captive portal). The token in the FortiGate login URL is one-time /
  // session-specific, so it MUST be passed in fresh via ?return=... on each
  // visit rather than hardcoded — a stale token here will simply fail.
  // Multi-site FortiGate redirect whitelist, populated from /config.js
  const SSPR_CONFIG = window.__SSPR_CONFIG__ || {};
  const ALLOWED_REDIRECT_HOSTS = SSPR_CONFIG.allowedRedirectHosts || { '172.15.0.1': 'http://172.15.0.1:1000/' };
  const FALLBACK_REDIRECT_URL = SSPR_CONFIG.defaultFallbackRedirectUrl || 'http://172.15.0.1:1000/';
  const REDIRECT_DELAY_SECONDS = 10;

  function resolveRedirectUrl() {
    try {
      const params = new URLSearchParams(window.location.search);
      const returnParam = params.get('return');
      if (returnParam) {
        const parsed = new URL(returnParam);
        // Only ever redirect to the known FortiGate host — never trust an
        // arbitrary external URL passed in the query string (open redirect).
        if (Object.prototype.hasOwnProperty.call(ALLOWED_REDIRECT_HOSTS, parsed.hostname)) {
          // Preserve the original return URL's path/query (it carries the
          // FortiGate captive-portal session's magic token) and only
          // normalize protocol/port from the per-host config — per-site
          // captive portal ports vary — do not assume 1000.
          const target = new URL(ALLOWED_REDIRECT_HOSTS[parsed.hostname]);
          parsed.protocol = target.protocol;
          parsed.port = target.port;
          return parsed.href;
        }
      }
    } catch (e) {
      // Malformed or missing ?return= — fall through to the safe default below.
    }
    return FALLBACK_REDIRECT_URL;
  }

  const REDIRECT_URL = resolveRedirectUrl();

  // Password policy: at least 6 chars, upper, lower, digit, special char
  const PASSWORD_POLICY_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{6,}$/;

  let lastIdentifier = '';

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------
  function setLoading(btn, isLoading) {
    btn.classList.toggle('is-loading', isLoading);
    btn.disabled = isLoading;
  }

  function showStatus(el, message, type) {
    el.textContent = message;
    el.classList.remove('is-success', 'is-error');
    el.classList.add('is-visible', type === 'success' ? 'is-success' : 'is-error');
  }

  function clearStatus(el) {
    el.classList.remove('is-visible', 'is-success', 'is-error');
    el.textContent = '';
  }

  async function postJSON(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    let data;
    try {
      data = await res.json();
    } catch (e) {
      data = { success: false, message: 'เกิดข้อผิดพลาดในการเชื่อมต่อกับเซิร์ฟเวอร์' };
    }
    return { ok: res.ok, data };
  }

  // ---------------------------------------------------------------------
  // Step 1: identify + request OTP
  // ---------------------------------------------------------------------
  async function requestOtp(identifier) {
    clearStatus(statusIdentify);
    setLoading(btnIdentify, true);

    const { data } = await postJSON('/api/identify', { identifier });

    setLoading(btnIdentify, false);

    if (data.success) {
      lastIdentifier = identifier;
      showStatus(
        statusIdentify,
        'ระบบได้ส่งรหัส OTP ไปยังอีเมลที่ลงทะเบียนไว้แล้ว รบกวนตรวจสอบรหัส OTP ที่อีเมลของท่าน',
        'success'
      );
      panelIdentify.hidden = true;
      panelVerify.hidden = false;
      panelVerify.classList.remove('panel-reveal');
      // retrigger reveal animation
      void panelVerify.offsetWidth;
      panelVerify.classList.add('panel-reveal');
      otpInput.focus();
    } else {
      showStatus(statusIdentify, data.message || 'เกิดข้อผิดพลาด กรุณาลองใหม่อีกครั้ง', 'error');
    }
  }

  formIdentify.addEventListener('submit', (e) => {
    e.preventDefault();
    const identifier = identifierInput.value.trim();
    if (!identifier) return;

    if (identifier.includes('@')) {
      showStatus(statusIdentify, 'กรุณากรอกเฉพาะชื่อผู้ใช้งาน (Username) เท่านั้น', 'error');
      identifierInput.focus();
      return;
    }

    requestOtp(identifier);
  });

  btnResend.addEventListener('click', () => {
    if (!lastIdentifier) return;
    clearStatus(statusVerify);
    requestOtp(lastIdentifier);
  });

  // ---------------------------------------------------------------------
  // Step 2: verify OTP + set new password
  // ---------------------------------------------------------------------
  formVerify.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearStatus(statusVerify);

    const otp = otpInput.value.trim();
    const newPassword = newPasswordInput.value;
    const confirmPassword = confirmPasswordInput.value;

    if (!PASSWORD_POLICY_REGEX.test(newPassword)) {
      showStatus(statusVerify, 'รหัสผ่านของท่านไม่ตรงตามเงื่อนไขความปลอดภัย กรุณาตั้งรหัสผ่านอีกครั้ง', 'error');
      newPasswordInput.focus();
      return;
    }

    if (newPassword !== confirmPassword) {
      showStatus(statusVerify, 'รหัสผ่านใหม่และรหัสผ่านยืนยันไม่ตรงกัน กรุณาตรวจสอบอีกครั้ง', 'error');
      confirmPasswordInput.focus();
      return;
    }

    setLoading(btnVerify, true);

    const { data } = await postJSON('/api/verify-otp', {
      identifier: lastIdentifier,
      otp,
      newPassword,
    });

    setLoading(btnVerify, false);

    if (data.success) {
      panelIdentify.hidden = true;
      panelVerify.hidden = true;
      statusIdentify.classList.remove('is-visible');
      clearStatus(statusVerify);
      panelSuccess.hidden = false;
      startRedirectCountdown();
    } else {
      showStatus(statusVerify, data.message || 'เกิดข้อผิดพลาด กรุณาลองใหม่อีกครั้ง', 'error');
    }
  });

  // ---------------------------------------------------------------------
  // Countdown + auto-redirect after successful reset
  // ---------------------------------------------------------------------
  const btnRedirectNow = document.getElementById('btn-redirect-now');

  function startRedirectCountdown() {
    if (btnRedirectNow) {
      btnRedirectNow.href = REDIRECT_URL;
    }

    let secondsLeft = REDIRECT_DELAY_SECONDS;
    if (redirectCountdownEl) redirectCountdownEl.textContent = secondsLeft;

    const timer = setInterval(() => {
      secondsLeft -= 1;
      if (redirectCountdownEl) redirectCountdownEl.textContent = Math.max(secondsLeft, 0);
      if (secondsLeft <= 0) {
        clearInterval(timer);
        window.location.href = REDIRECT_URL;
      }
    }, 1000);
  }

  // ---------------------------------------------------------------------
  // Password visibility toggles
  // ---------------------------------------------------------------------
  togglePasswordBtn.addEventListener('click', () => {
    const isPassword = newPasswordInput.type === 'password';
    newPasswordInput.type = isPassword ? 'text' : 'password';
  });

  toggleConfirmPasswordBtn.addEventListener('click', () => {
    const isPassword = confirmPasswordInput.type === 'password';
    confirmPasswordInput.type = isPassword ? 'text' : 'password';
  });

  // ---------------------------------------------------------------------
  // OTP input: digits only
  // ---------------------------------------------------------------------
  otpInput.addEventListener('input', () => {
    otpInput.value = otpInput.value.replace(/\D/g, '').slice(0, 6);
  });
})();
