(function () {
    'use strict';
    var __ = wp.i18n.__, _n = wp.i18n._n, sprintf = wp.i18n.sprintf;

    var wrap = document.getElementById('sitefort-2fa-profile');
    if (!wrap) return;

    var nonce   = wrap.dataset.nonce;
    var apiRoot = wrap.dataset.apiRoot;

    var statusRow  = document.getElementById('sp2fa-status-row');
    var actionsRow = document.getElementById('sp2fa-actions-row');
    var setupRow   = document.getElementById('sp2fa-setup-row');
    var confirmRow = document.getElementById('sp2fa-confirm-row');
    var codesRow   = document.getElementById('sp2fa-codes-row');
    var regenRow   = document.getElementById('sp2fa-regen-row');
    var disableRow = document.getElementById('sp2fa-disable-row');

    function api(method, endpoint, body) {
        var opts = {
            method: method,
            headers: { 'X-WP-Nonce': nonce, 'Content-Type': 'application/json' },
        };
        if (body) opts.body = JSON.stringify(body);
        return fetch(apiRoot + 'sitefort/v1' + endpoint, opts).then(function (r) {
            if (!r.ok) return r.json().then(function (d) { throw d; });
            return r.json();
        });
    }

    function show(el) { if (el) el.style.display = ''; }
    function hide(el) { if (el) el.style.display = 'none'; }
    function esc(s) {
        // Escape both HTML text and quoted attributes, including translated copy.
        return String(s).replace(/[&<>"']/g, function (character) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[character];
        });
    }
    function setMsg(id, text, type) {
        var el = document.getElementById(id);
        if (!el) return;
        el.textContent = text;
        el.className = 'sp2fa-msg ' + (type || '');
        show(el);
    }
    function hideMsg(id) {
        var el = document.getElementById(id);
        if (!el) return;
        el.textContent = '';
        hide(el);
    }
    function getApiMessage(err, fallback) {
        if (err && typeof err.message === 'string' && err.message) {
            return err.message;
        }
        return fallback;
    }
    function updateRecoveryCount(count) {
        if (!statusRow || typeof count !== 'number' || !Number.isFinite(count) || count < 0) return;

        // translators: %d: number of unused recovery codes.
        var label = sprintf(/* translators: %d: remaining recovery code count. */ _n('%d recovery code remaining', '%d recovery codes remaining', count, 'sitefort'), count);
        var countEl = statusRow.querySelector('.sp2fa-recovery-count');
        if (countEl) {
            countEl.textContent = label;
            return;
        }

        var methodLabel = statusRow.querySelector('.sp2fa-method-label');
        var td = statusRow.querySelector('td');
        if (!td) return;

        countEl = document.createElement('span');
        countEl.className = 'sp2fa-recovery-count';
        countEl.textContent = label;

        if (methodLabel && methodLabel.nextSibling) {
            td.insertBefore(countEl, methodLabel.nextSibling);
        } else {
            td.appendChild(countEl);
        }
    }

    function formatSecret(secret) {
        return secret.replace(/(.{4})/g, '$1 ').trim();
    }

    function renderRecoveryCodes(codes, isNew) {
        var title = isNew ? __("New Recovery Codes", 'sitefort') : __("Save Your Recovery Codes", 'sitefort');
        var h = '';
        h += '<div class="sp2fa-card sp2fa-card-warn">';
        h += '<div class="sp2fa-card-header">';
        h += '<svg width="20" height="20" viewBox="0 0 20 20" fill="none" style="flex-shrink:0;"><path d="M10 2L1.5 17h17L10 2z" stroke="#92400e" stroke-width="1.5" fill="#fef3c7"/><path d="M10 8v3M10 13.5v.5" stroke="#92400e" stroke-width="1.5" stroke-linecap="round"/></svg>';
        h += '<strong>' + esc(title) + '</strong>';
        h += '</div>';
        h += '<p class="sp2fa-card-desc">' + esc(__('Store these codes in a safe place. Each code can only be used once.', 'sitefort')) + '</p>';
        h += '<div class="sp2fa-codes-grid">';
        codes.forEach(function (c) {
            h += '<code class="sp2fa-code-item">' + esc(c) + '</code>';
        });
        h += '</div>';
        h += '<button type="button" class="button sp2fa-copy-codes" data-codes="' + esc(codes.join('\n')) + '">' + esc(__('Copy codes', 'sitefort')) + '</button>';
        h += '</div>';
        return h;
    }

    var btnSetup    = document.getElementById('sp2fa-btn-setup');
    var btnTotp     = document.getElementById('sp2fa-choose-totp');
    var btnEmail    = document.getElementById('sp2fa-choose-email');
    var btnContinue = document.getElementById('sp2fa-btn-continue');
    var btnCancel   = document.getElementById('sp2fa-btn-cancel');
    var selectedMethod = '';

    function selectSetupMethod(method) {
        selectedMethod = method;
        if (btnTotp) {
            btnTotp.classList.toggle('is-selected', method === 'totp');
            btnTotp.setAttribute('aria-pressed', method === 'totp' ? 'true' : 'false');
        }
        if (btnEmail) {
            btnEmail.classList.toggle('is-selected', method === 'email');
            btnEmail.setAttribute('aria-pressed', method === 'email' ? 'true' : 'false');
        }
        if (btnContinue) btnContinue.disabled = !selectedMethod;
        hideMsg('sp2fa-setup-msg');
        var setupPw = document.getElementById('sp2fa-setup-pw');
        if (setupPw) setupPw.focus();
    }

    function resetSetupForm() {
        selectedMethod = '';
        if (btnTotp) {
            btnTotp.classList.remove('is-selected');
            btnTotp.setAttribute('aria-pressed', 'false');
        }
        if (btnEmail) {
            btnEmail.classList.remove('is-selected');
            btnEmail.setAttribute('aria-pressed', 'false');
        }
        if (btnContinue) {
            btnContinue.disabled = true;
            btnContinue.textContent = __("Continue", 'sitefort');
        }
        var setupPw = document.getElementById('sp2fa-setup-pw');
        if (setupPw) setupPw.value = '';
    }

    if (btnSetup) {
        btnSetup.addEventListener('click', function () {
            hide(actionsRow);
            show(setupRow);
            resetSetupForm();
            hideMsg('sp2fa-setup-msg');
            var firstMethod = btnTotp || btnEmail;
            if (firstMethod) firstMethod.focus();
        });
    }

    if (btnCancel) {
        btnCancel.addEventListener('click', function () {
            hide(setupRow); hide(confirmRow); hide(codesRow);
            hideMsg('sp2fa-setup-msg');
            resetSetupForm();
            show(actionsRow);
        });
    }

    if (btnTotp) btnTotp.addEventListener('click', function () { selectSetupMethod('totp'); });
    if (btnEmail) btnEmail.addEventListener('click', function () { selectSetupMethod('email'); });

    if (btnContinue) {
        btnContinue.addEventListener('click', function () {
            if (!selectedMethod) {
                setMsg('sp2fa-setup-msg', __("Please select a verification method.", 'sitefort'), 'error');
                return;
            }
            btnContinue.disabled = true;
            btnContinue.textContent = __("Continuing...", 'sitefort');
            startSetup(selectedMethod);
        });
    }

    var setupPasswordInput = document.getElementById('sp2fa-setup-pw');
    if (setupPasswordInput && btnContinue) {
        setupPasswordInput.addEventListener('keydown', function (event) {
            if (event.key === 'Enter') {
                event.preventDefault();
                btnContinue.click();
            }
        });
    }

    function startSetup(method) {
        var setupPwInput = document.getElementById('sp2fa-setup-pw');
        var setupPassword = setupPwInput ? setupPwInput.value : '';
        if (!setupPassword) {
            setMsg('sp2fa-setup-msg', __("Please enter your password to continue.", 'sitefort'), 'error');
            if (btnContinue) {
                btnContinue.disabled = false;
                btnContinue.textContent = __("Continue", 'sitefort');
            }
            return;
        }

        hideMsg('sp2fa-setup-msg');
        hide(setupRow);
        show(confirmRow);

        var content = document.getElementById('sp2fa-confirm-content');
        content.innerHTML = "<div class=\"sp2fa-loading\"><span class=\"spinner is-active\" style=\"float:none;margin:0 8px 0 0;\"></span>" + esc(__("Preparing setup...", 'sitefort')) + "</div>";

        api('POST', '/2fa/setup', { method: method, password: setupPassword }).then(function (data) {
            if (setupPwInput) setupPwInput.value = '';
            var h = '';

            if (method === 'totp' && data.secret) {
                h += '<div class="sp2fa-setup-totp">';

                h += "<p class=\"sp2fa-step-label\">" + esc(__("Step 1: Scan with your authenticator app", 'sitefort')) + "</p>";
                h += "<p class=\"sp2fa-step-desc\">" + esc(__("Open Google Authenticator, Authy, 1Password, or any TOTP app and scan this QR code:", 'sitefort')) + "</p>";

                h += '<div class="sp2fa-qr-wrapper">';
                if (data.qr_svg) {
                    h += '<img src="' + esc(data.qr_svg) + '" alt="' + esc(__('QR Code', 'sitefort')) + '" width="200" height="200" class="sp2fa-qr-img" />';
                }
                h += '</div>';

                h += '<details class="sp2fa-manual-toggle">';
                h += "<summary>" + esc(__("Can't scan? Enter key manually", 'sitefort')) + "</summary>";
                h += '<div class="sp2fa-manual-key">';
                h += '<code id="sp2fa-secret-display">' + esc(formatSecret(data.secret)) + '</code>';
                h += "<button type=\"button\" class=\"sp2fa-copy-btn\" id=\"sp2fa-copy-secret\" title=\"" + esc(__("Copy to clipboard", 'sitefort')) + "\">";
                h += '<svg width="16" height="16" viewBox="0 0 16 16" fill="none"><rect x="5" y="5" width="9" height="9" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M3.5 10.5h-1a1 1 0 01-1-1v-7a1 1 0 011-1h7a1 1 0 011 1v1" stroke="currentColor" stroke-width="1.3"/></svg>';
                h += '</button>';
                h += '</div>';
                h += "<p class=\"description\">" + esc(__("Enter this key in your authenticator app. Spaces are for readability only.", 'sitefort')) + "</p>";
                h += '</details>';

                h += '<div class="sp2fa-divider"></div>';

                h += "<p class=\"sp2fa-step-label\">" + esc(__("Step 2: Verify your setup", 'sitefort')) + "</p>";
                h += '<div class="sp2fa-verify-input">';
                h += "<label for=\"sp2fa-code\">" + esc(__("Verification Code", 'sitefort')) + "</label>";
                h += '<input type="text" id="sp2fa-code" maxlength="6" size="8" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" placeholder="000000" class="regular-text" />';
                h += "<p class=\"description\">" + esc(__("Enter the 6-digit code shown in your authenticator app.", 'sitefort')) + "</p>";
                h += '</div>';

                h += '</div>';

            } else {
                h += '<div class="sp2fa-setup-email">';
                h += '<div id="sp2fa-email-status" class="sp2fa-card sp2fa-card-info">';
                h += '<div class="sp2fa-card-header">';
                h += '<svg width="20" height="20" viewBox="0 0 20 20" fill="none" style="flex-shrink:0;"><rect x="2" y="4" width="16" height="12" rx="2" stroke="#1e40af" stroke-width="1.5" fill="#dbeafe"/><path d="M2 6l8 5 8-5" stroke="#1e40af" stroke-width="1.5"/></svg>';
                h += "<strong>" + esc(__("Sending verification code...", 'sitefort')) + "</strong>";
                h += '</div>';
                h += "<p class=\"sp2fa-card-desc\">" + esc(__("We are sending a 6-digit code to your email address.", 'sitefort')) + "</p>";
                h += '</div>';
                h += '<div id="sp2fa-email-form" style="display:none;">';
                h += '<div class="sp2fa-verify-input">';
                h += "<label for=\"sp2fa-code\">" + esc(__("Email Verification Code", 'sitefort')) + "</label>";
                h += '<input type="text" id="sp2fa-code" maxlength="6" size="8" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" placeholder="000000" class="regular-text" />';
                h += "<p class=\"description\">" + esc(__("Enter the 6-digit code from the email we sent.", 'sitefort')) + "</p>";
                h += "<p style=\"margin-top:6px;\"><a href=\"#\" id=\"sp2fa-resend\" class=\"sp2fa-link-subtle\">" + esc(__("Resend code", 'sitefort')) + "</a></p>";
                h += '</div>';
                h += '</div>';
                h += '</div>';
            }

            h += '<div id="sp2fa-confirm-msg" class="sp2fa-msg" style="display:none;"></div>';
            h += '<div class="sp2fa-actions-bar">';
            if (method === 'email') {
                h += "<button type=\"button\" class=\"button button-primary\" id=\"sp2fa-btn-verify\" style=\"display:none;\">" + esc(__("Verify & Activate", 'sitefort')) + "</button>";
            } else {
                h += "<button type=\"button\" class=\"button button-primary\" id=\"sp2fa-btn-verify\">" + esc(__("Verify & Activate", 'sitefort')) + "</button>";
            }
            h += "<button type=\"button\" class=\"button\" id=\"sp2fa-btn-back\">" + esc(__("Cancel", 'sitefort')) + "</button>";
            h += '</div>';

            content.innerHTML = h;

            var emailForm = document.getElementById('sp2fa-email-form');
            var verifyBtn = document.getElementById('sp2fa-btn-verify');
            if (emailForm) {
                api('POST', '/2fa/send-email-otp', { context: 'setup' }).then(function () {
                    var banner = document.getElementById('sp2fa-email-status');
                    if (banner) {
                        banner.className = 'sp2fa-card sp2fa-card-info';
                        banner.innerHTML = '<div class="sp2fa-card-header">'
                            + '<svg width="20" height="20" viewBox="0 0 20 20" fill="none" style="flex-shrink:0;"><rect x="2" y="4" width="16" height="12" rx="2" stroke="#1e40af" stroke-width="1.5" fill="#dbeafe"/><path d="M2 6l8 5 8-5" stroke="#1e40af" stroke-width="1.5"/></svg>'
                            + "<strong>" + esc(__("Verification code sent", 'sitefort')) + "</strong>"
                            + '</div>'
                            + "<p class=\"sp2fa-card-desc\">" + esc(__("We sent a 6-digit code to your email address. It expires in 10 minutes.", 'sitefort')) + "</p>";
                    }
                    show(emailForm);
                    if (verifyBtn) verifyBtn.style.display = '';
                    var ci = document.getElementById('sp2fa-code');
                    if (ci) ci.focus();
                }).catch(function (err) {
                    var banner = document.getElementById('sp2fa-email-status');
                    if (banner) {
                        var msg = (err && err.message) ? err.message : __("Email delivery failed. Please check your site's email configuration (SMTP settings) and try again.", 'sitefort');
                        banner.className = 'sp2fa-card sp2fa-card-error';
                        banner.innerHTML = '<div class="sp2fa-card-header">'
                            + '<svg width="20" height="20" viewBox="0 0 20 20" fill="none" style="flex-shrink:0;"><circle cx="10" cy="10" r="8" stroke="#dc2626" stroke-width="1.5" fill="#fef2f2"/><path d="M10 6v5M10 13.5v.5" stroke="#dc2626" stroke-width="1.5" stroke-linecap="round"/></svg>'
                            + "<strong>" + esc(__("Email delivery failed", 'sitefort')) + "</strong>"
                            + '</div>'
                            + '<p class="sp2fa-card-desc">' + esc(msg) + '</p>';
                    }
                    if (verifyBtn) verifyBtn.style.display = 'none';
                });
            }

            var codeInput = document.getElementById('sp2fa-code');
            if (codeInput && !emailForm) codeInput.focus();

            var copyBtn = document.getElementById('sp2fa-copy-secret');
            if (copyBtn) {
                copyBtn.addEventListener('click', function () {
                    navigator.clipboard.writeText(data.secret).then(function () {
                        copyBtn.innerHTML = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none"><path d="M3 8.5l3 3 7-7" stroke="#059669" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
                        setTimeout(function () {
                            copyBtn.innerHTML = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none"><rect x="5" y="5" width="9" height="9" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M3.5 10.5h-1a1 1 0 01-1-1v-7a1 1 0 011-1h7a1 1 0 011 1v1" stroke="currentColor" stroke-width="1.3"/></svg>';
                        }, 2000);
                    });
                });
            }

            var resendLink = document.getElementById('sp2fa-resend');
            if (resendLink) {
                resendLink.addEventListener('click', function (e) {
                    e.preventDefault();
                    resendLink.textContent = __("Sending...", 'sitefort');
                    api('POST', '/2fa/send-email-otp', { context: 'setup' }).then(function (data) {
                        setMsg('sp2fa-confirm-msg', data.message || __("Verification code sent to your email.", 'sitefort'), 'success');
                        resendLink.textContent = __("Resend code", 'sitefort');
                    }).catch(function (err) {
                        var msg = (err && err.message) ? err.message : __("Email delivery failed. Please check your site's email configuration.", 'sitefort');
                        setMsg('sp2fa-confirm-msg', msg, 'error');
                        resendLink.textContent = __("Resend code", 'sitefort');
                    });
                });
            }

            document.getElementById('sp2fa-btn-verify').addEventListener('click', function () {
                var code = document.getElementById('sp2fa-code').value.trim();
                if (!/^\d{6}$/.test(code)) {
                    setMsg('sp2fa-confirm-msg', __("Please enter a valid 6-digit code.", 'sitefort'), 'error');
                    return;
                }
                this.disabled = true;
                this.textContent = __("Verifying...", 'sitefort');
                api('POST', '/2fa/confirm', { code: code }).then(function () {
                    hide(confirmRow);
                    show(codesRow);
                    var codesContent = document.getElementById('sp2fa-codes-content');
                    var ch = '';
                    ch += '<div class="sp2fa-success-banner">';
                    ch += '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="10" fill="#d1fae5" stroke="#059669" stroke-width="1.5"/><path d="M8 12.5l2.5 2.5 5-5" stroke="#059669" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
                    ch += '<div>';
                    ch += "<strong>" + esc(__("Two-factor authentication enabled", 'sitefort')) + "</strong>";
                    ch += "<p>" + esc(__("Your account is now protected with an additional layer of security.", 'sitefort')) + "</p>";
                    ch += '</div>';
                    ch += '</div>';
                    if (data.recovery_codes && data.recovery_codes.length) {
                        ch += renderRecoveryCodes(data.recovery_codes, false);
                    }
                    ch += "<div class=\"sp2fa-actions-bar\"><button type=\"button\" class=\"button button-primary\" id=\"sp2fa-btn-done\">" + esc(__("Done", 'sitefort')) + "</button></div>";
                    codesContent.innerHTML = ch;

                    bindCopyCodes();
                    document.getElementById('sp2fa-btn-done').addEventListener('click', function () {
                        location.reload();
                    });
                }).catch(function (err) {
                    setMsg('sp2fa-confirm-msg', getApiMessage(err, __("Invalid code. Please try again.", 'sitefort')), 'error');
                    var btn = document.getElementById('sp2fa-btn-verify');
                    btn.disabled = false;
                    btn.textContent = __("Verify & Activate", 'sitefort');
                });
            });

            document.getElementById('sp2fa-btn-back').addEventListener('click', function () {
                hide(confirmRow);
                content.innerHTML = '';
                resetSetupForm();
                show(actionsRow);
            });

        }).catch(function (err) {
            hide(confirmRow);
            show(setupRow);
            if (btnContinue) {
                btnContinue.disabled = false;
                btnContinue.textContent = __("Continue", 'sitefort');
            }
            setMsg('sp2fa-setup-msg', getApiMessage(err, __("Failed to start two-factor setup.", 'sitefort')), 'error');
        });
    }

    var btnShowDisable = document.getElementById('sp2fa-btn-show-disable');
    var btnDisable     = document.getElementById('sp2fa-btn-disable');
    var btnCancelDis   = document.getElementById('sp2fa-btn-cancel-disable');

    if (btnShowDisable) {
        btnShowDisable.addEventListener('click', function () {
            hide(regenRow);
            hide(actionsRow);
            show(disableRow);
            var pw = document.getElementById('sp2fa-disable-pw');
            if (pw) pw.focus();
        });
    }
    if (btnCancelDis) {
        btnCancelDis.addEventListener('click', function () {
            hideMsg('sp2fa-disable-msg');
            var pw = document.getElementById('sp2fa-disable-pw');
            if (pw) pw.value = '';
            hide(disableRow);
            show(actionsRow);
        });
    }
    if (btnDisable) {
        btnDisable.addEventListener('click', function () {
            var pw = document.getElementById('sp2fa-disable-pw').value;
            if (!pw) {
                setMsg('sp2fa-disable-msg', __("Enter your current password.", 'sitefort'), 'error');
                return;
            }
            btnDisable.disabled = true;
            btnDisable.textContent = __("Disabling...", 'sitefort');
            api('POST', '/2fa/disable', { password: pw }).then(function () {
                location.reload();
            }).catch(function (err) {
                setMsg('sp2fa-disable-msg', getApiMessage(err, __("Incorrect password.", 'sitefort')), 'error');
                btnDisable.disabled = false;
                btnDisable.textContent = __("Disable 2FA", 'sitefort');
            });
        });
    }

    var btnShowRegen    = document.getElementById('sp2fa-btn-regen');
    var btnSendRegenEmail = document.getElementById('sp2fa-btn-send-regen-email');
    var btnConfirmRegen = document.getElementById('sp2fa-btn-confirm-regen');
    var btnCancelRegen  = document.getElementById('sp2fa-btn-cancel-regen');
    var regenCodeField = document.getElementById('sp2fa-regen-code-field');
    var regenDescription = document.getElementById('sp2fa-regen-desc');
    var regenEmailSent = false;

    function setRegenEmailState(sent) {
        if (!btnSendRegenEmail || !btnConfirmRegen) return;
        regenEmailSent = sent;
        if (regenCodeField) regenCodeField.style.display = sent ? '' : 'none';
        if (regenDescription) {
            regenDescription.textContent = sent
                ? __("Enter the code sent to your email. Your current recovery codes will be replaced.", 'sitefort')
                : __("Enter your current password to receive a verification code by email.", 'sitefort');
        }
        btnConfirmRegen.style.display = sent ? '' : 'none';
        btnSendRegenEmail.className = sent ? 'button sp2fa-resend-button' : 'button button-primary';
        btnSendRegenEmail.textContent = sent ? __("Resend code", 'sitefort') : __("Send email code", 'sitefort');
        btnConfirmRegen.classList.toggle('button-primary', sent);
        var actions = btnConfirmRegen.parentNode;
        if (actions) {
            actions.insertBefore(sent ? btnConfirmRegen : btnSendRegenEmail, sent ? btnSendRegenEmail : btnConfirmRegen);
        }
    }

    if (btnShowRegen) {
        btnShowRegen.addEventListener('click', function () {
            hide(disableRow);
            hide(actionsRow);
            show(regenRow);
            hideMsg('sp2fa-regen-msg');
            setRegenEmailState(regenEmailSent);
            var pw = document.getElementById('sp2fa-regen-pw');
            if (pw) pw.focus();
        });
    }

    if (btnCancelRegen) {
        btnCancelRegen.addEventListener('click', function () {
            hideMsg('sp2fa-regen-msg');
            var pw = document.getElementById('sp2fa-regen-pw');
            if (pw) pw.value = '';
            var code = document.getElementById('sp2fa-regen-code');
            if (code) code.value = '';
            setRegenEmailState(false);
            hide(regenRow);
            show(actionsRow);
        });
    }

    if (btnSendRegenEmail) {
        btnSendRegenEmail.addEventListener('click', function () {
            var pw = document.getElementById('sp2fa-regen-pw').value;
            if (!pw) {
                setMsg('sp2fa-regen-msg', __("Enter your current password first.", 'sitefort'), 'error');
                return;
            }

            btnSendRegenEmail.disabled = true;
            btnSendRegenEmail.textContent = __("Sending...", 'sitefort');
            api('POST', '/2fa/send-email-otp', { context: 'recovery_codes', password: pw }).then(function (data) {
                setRegenEmailState(true);
                setMsg('sp2fa-regen-msg', data.message || __("Verification code sent to your email.", 'sitefort'), 'success');
                var code = document.getElementById('sp2fa-regen-code');
                if (code) {
                    code.value = '';
                    code.focus();
                }
            }).catch(function (err) {
                setMsg('sp2fa-regen-msg', getApiMessage(err, __("Verification code could not be sent.", 'sitefort')), 'error');
            }).finally(function () {
                btnSendRegenEmail.disabled = false;
                setRegenEmailState(regenEmailSent);
            });
        });
    }

    if (btnConfirmRegen) {
        btnConfirmRegen.addEventListener('click', function () {
            var pw = document.getElementById('sp2fa-regen-pw').value;
            var code = document.getElementById('sp2fa-regen-code').value;
            if (!pw || !/^\d{6}$/.test(code)) {
                setMsg('sp2fa-regen-msg', __("Enter your password and the 6-digit email code.", 'sitefort'), 'error');
                return;
            }

            btnConfirmRegen.disabled = true;
            btnConfirmRegen.textContent = __("Generating...", 'sitefort');

            api('POST', '/2fa/regenerate-codes', { password: pw, code: code }).then(function (data) {
                if (data.recovery_codes) {
                    var container = document.getElementById('sp2fa-new-codes');
                    container.innerHTML = renderRecoveryCodes(data.recovery_codes, true);
                    show(container);
                    bindCopyCodes();
                    updateRecoveryCount(data.recovery_codes.length);
                }

                hideMsg('sp2fa-regen-msg');
                var pwInput = document.getElementById('sp2fa-regen-pw');
                if (pwInput) pwInput.value = '';
                var codeInput = document.getElementById('sp2fa-regen-code');
                if (codeInput) codeInput.value = '';
                hide(regenRow);
                show(actionsRow);
                btnConfirmRegen.disabled = false;
                btnConfirmRegen.textContent = __("Generate New Recovery Codes", 'sitefort');
                setRegenEmailState(false);
            }).catch(function (err) {
                setMsg('sp2fa-regen-msg', getApiMessage(err, __("Unable to regenerate recovery codes.", 'sitefort')), 'error');
                btnConfirmRegen.disabled = false;
                btnConfirmRegen.textContent = __("Generate New Recovery Codes", 'sitefort');
            });
        });
    }

    function bindCopyCodes() {
        var btns = document.querySelectorAll('.sp2fa-copy-codes');
        btns.forEach(function (btn) {
            btn.addEventListener('click', function () {
                var codes = btn.getAttribute('data-codes');
                navigator.clipboard.writeText(codes).then(function () {
                    btn.textContent = __("Copied!", 'sitefort');
                    setTimeout(function () { btn.textContent = __("Copy codes", 'sitefort'); }, 2000);
                });
            });
        });
    }
})();
