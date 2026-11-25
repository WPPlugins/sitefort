(function() {
	function onReady(callback) {
		if (document.readyState === 'loading') {
			document.addEventListener('DOMContentLoaded', callback);
			return;
		}

		callback();
	}

	function makeUpgradeLinkExternal() {
		var links = document.querySelectorAll('#adminmenu .sitefort-upgrade-nav-link');
		links.forEach(function(span) {
			var anchor = span.closest('a');
			if (!anchor) {
				return;
			}

			anchor.target = '_blank';
			anchor.rel = 'noopener noreferrer';
		});
	}

	function dismissNotice(button) {
		var notice = button.closest('.sitefort-brand-notice');
		var action = notice.getAttribute('data-dismiss-action') || '';
		if (!action) {
			notice.remove();
			return;
		}

		var ajaxUrl = notice.getAttribute('data-ajax-url') || '';
		var nonce = notice.getAttribute('data-nonce') || '';
		if (!ajaxUrl || !nonce || typeof window.fetch !== 'function' || typeof window.FormData === 'undefined') {
			return;
		}

		var payload = new FormData();
		payload.append('action', action);
		payload.append('_ajax_nonce', nonce);
		button.disabled = true;

		window.fetch(ajaxUrl, {
			method: 'POST',
			body: payload,
			credentials: 'same-origin'
		}).then(function(response) {
			if (!response.ok) {
				throw new Error('sitefort_notice_dismiss_failed');
			}

			return response.json();
		}).then(function(data) {
			if (!data || data.success !== true) {
				throw new Error('sitefort_notice_dismiss_rejected');
			}

			notice.remove();
		}).catch(function() {
			button.disabled = false;
		});
	}

	onReady(function() {
		makeUpgradeLinkExternal();
	});

	document.addEventListener('click', function(event) {
		var button = event.target instanceof Element ? event.target.closest('.sitefort-brand-notice [data-sitefort-notice-dismiss]') : null;
		if (button) {
			dismissNotice(button);
		}
	});
}());
