(function() {
	var form = document.getElementById('sitefort_2fa_form');
	if (!form) {
		return;
	}

	var codeInput = form.querySelector('[data-sitefort-code]');
	if (codeInput) {
		var otp = form.querySelector('[data-sitefort-otp]');
		var slots = otp ? otp.querySelectorAll('.sitefort-2fa-otp-slot') : [];

		var render = function() {
			if (!slots.length) {
				return;
			}
			var value = codeInput.value;
			var focused = document.activeElement === codeInput;
			var active = Math.min(value.length, slots.length - 1);
			for (var i = 0; i < slots.length; i++) {
				slots[i].textContent = value.charAt(i);
				slots[i].classList.toggle('is-filled', i < value.length);
				slots[i].classList.toggle('is-active', focused && i === active);
			}
		};

		// Keep only digits so pasted "123 456" or "123-456" fits the 6-digit field.
		var setDigits = function(raw) {
			if (otp) {
				otp.classList.remove('is-invalid');
			}
			var digits = raw.replace(/\D+/g, '').slice(0, 6);
			if (digits !== codeInput.value) {
				codeInput.value = digits;
			}
			render();
		};

		// The slots only show a caret at the end, so keep the real one there too.
		var caretToEnd = function() {
			var end = codeInput.value.length;
			try {
				codeInput.setSelectionRange(end, end);
			} catch {}
		};

		codeInput.setAttribute('maxlength', '6');
		codeInput.addEventListener('input', function() {
			setDigits(codeInput.value);
		});
		codeInput.addEventListener('paste', function(event) {
			var text = event.clipboardData ? event.clipboardData.getData('text') : '';
			if (!text) {
				return;
			}
			event.preventDefault();
			setDigits(text);
		});
		codeInput.addEventListener('keydown', function(event) {
			if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].indexOf(event.key) !== -1) {
				event.preventDefault();
			}
		});
		codeInput.addEventListener('focus', function() {
			caretToEnd();
			render();
		});
		codeInput.addEventListener('click', caretToEnd);
		codeInput.addEventListener('blur', render);

		if (otp) {
			otp.classList.toggle('is-invalid', codeInput.getAttribute('aria-invalid') === 'true');
			otp.classList.add('is-ready');
		}
		render();
	}

	// autofocus is skipped after some redirects; only take focus if nothing else has it.
	var autofocus = form.querySelector('[autofocus]');
	if (autofocus && (document.activeElement === document.body || !document.activeElement)) {
		autofocus.focus();
	}

	var submitButton = document.getElementById('wp-submit');
	var submitLabel = submitButton ? submitButton.textContent : '';
	var submitting = false;

	form.addEventListener('submit', function(event) {
		if (submitting) {
			event.preventDefault();
			return;
		}
		submitting = true;
		// aria-disabled instead of disabled so the button still posts with the form.
		if (submitButton) {
			submitButton.setAttribute('aria-disabled', 'true');
			submitButton.textContent = submitButton.getAttribute('data-busy-label') || submitLabel;
		}
	});

	// Back/forward cache restores the busy state otherwise.
	window.addEventListener('pageshow', function(event) {
		if (!event.persisted) {
			return;
		}
		submitting = false;
		if (submitButton) {
			submitButton.removeAttribute('aria-disabled');
			submitButton.textContent = submitLabel;
		}
	});

	var resend = document.querySelector('[data-sitefort-resend]');
	if (!resend) {
		return;
	}

	var label = resend.textContent;
	var waitLabel = resend.getAttribute('data-wait-label') || '';
	var deadline = Date.now() + (parseInt(resend.getAttribute('data-wait'), 10) || 0) * 1000;

	function tick() {
		var left = Math.ceil((deadline - Date.now()) / 1000);
		if (left <= 0 || !waitLabel) {
			resend.disabled = false;
			resend.textContent = label;
			return;
		}
		resend.disabled = true;
		resend.textContent = waitLabel.replace('%d', String(left));
		window.setTimeout(tick, 1000);
	}
	tick();
}());
