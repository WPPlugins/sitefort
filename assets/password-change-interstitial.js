(function() {
	if (typeof wp === 'undefined' || !wp.i18n || typeof wp.passwordStrength === 'undefined') {
		return;
	}
	var __ = wp.i18n.__, sprintf = wp.i18n.sprintf;

	var config = window.sitefortPasswordChange || {};
	var labels = config.labels || {};
	// wp_localize_script sends scalars as strings.
	var required = parseInt(config.required, 10);
	if (isNaN(required)) {
		required = 3;
	}
	var pass1 = document.getElementById('pass1');
	var pass2 = document.getElementById('pass2');
	var result = document.getElementById('pass-strength-result');
	if (!pass1 || !pass2 || !result) {
		return;
	}

	function check() {
		var score = wp.passwordStrength.meter(pass1.value, wp.passwordStrength.userInputDisallowedList(), pass2.value);
		result.className = 'hide-if-no-js';

		if (!pass1.value) {
			result.textContent = '';
			return;
		}

		// The meter returns 5 for a confirm-field mismatch, -1 when it cannot score.
		if (score === 5) {
			result.textContent = config.mismatch || __('Passwords do not match', 'sitefort');
			result.className += ' bad';
			return;
		}

		if (score < 0) {
			result.textContent = '';
			return;
		}

		var label = labels[score] || '';

		if (score >= required) {
			result.textContent = label;
			result.className += ' strong';
			return;
		}

		// translators: 1: current password strength, 2: required strength message.
		result.textContent = config.needs ? sprintf(/* translators: 1: current password strength label, 2: required strength label. */ __('%1$s - %2$s', 'sitefort'), label, config.needs) : label;
		result.className += score >= 2 ? ' good' : ' bad';
	}

	pass1.addEventListener('input', check);
	pass2.addEventListener('input', check);
}());
