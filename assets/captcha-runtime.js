( function () {
	'use strict';
	var __ = wp.i18n.__;

	function formFor( element ) {
		return element && element.closest ? element.closest( 'form' ) : null;
	}

	function tokenField( form ) {
		return form ? form.querySelector( '.sitefort-captcha-token' ) : null;
	}

	function submitterFor( event, form ) {
		if ( event && event.submitter && event.submitter.form === form ) {
			return event.submitter;
		}
		return form ? form.querySelector( 'button[type="submit"], input[type="submit"], button:not([type])' ) : null;
	}

	function setToken( form, token ) {
		if ( ! form ) {
			return;
		}
		form.querySelectorAll( '.sitefort-captcha-token' ).forEach( function ( field ) {
			field.value = token || '';
		} );
	}

	function clearFormError( form ) {
		var error = form ? form.querySelector( '.sitefort-captcha-error' ) : null;
		if ( error && error.parentNode ) {
			error.parentNode.removeChild( error );
		}
	}

	function showFormError( form, message ) {
		if ( ! form ) {
			return;
		}
		var error = form.querySelector( '.sitefort-captcha-error' );
		if ( ! error ) {
			error = document.createElement( 'p' );
			error.className = 'sitefort-captcha-error';
			error.setAttribute( 'role', 'alert' );
			var anchor = form.querySelector( '.sitefort-login-captcha, .sitefort-recaptcha-v2-invisible, .sitefort-captcha-token' );
			if ( anchor && anchor.parentNode ) {
				anchor.parentNode.insertBefore( error, anchor.nextSibling );
			} else {
				form.appendChild( error );
			}
		}
		error.textContent = message;
	}

	function beginVerification( form ) {
		if ( ! form || form.dataset.sitefortCaptchaPending === '1' ) {
			return false;
		}
		form.dataset.sitefortCaptchaPending = '1';
		clearFormError( form );
		return true;
	}

	function endVerification( form ) {
		if ( form ) {
			form.removeAttribute( 'data-sitefort-captcha-pending' );
		}
	}

	function verificationFailed( form, message, provider, widget ) {
		endVerification( form );
		setToken( form, '' );
		showFormError( form, message || __("Security verification could not be completed. Please try again.", 'sitefort') );
		if ( typeof widget !== 'undefined' && widget !== null ) {
			resetWidget( provider || '', widget );
		}
	}

	function turnstileErrorMessage( errorCode ) {
		var code = String( errorCode || '' );
		if ( code === '110100' || code === '110110' || code === '400020' || code === '400070' || code === '110200' ) {
			return __("Security verification is not configured for this website. Please contact the site administrator.", 'sitefort');
		}
		if ( code === '110600' || code === '110620' ) {
			return __("Security verification timed out. Please try again.", 'sitefort');
		}
		if ( code === '200500' ) {
			return __("Security verification could not load. Check your connection or browser extensions and try again.", 'sitefort');
		}
		return __("Security verification could not be completed. Please try again.", 'sitefort');
	}

	function waitForRecaptchaReady( callback, onFailure ) {
		var completed = false;
		var timeout = window.setTimeout( function () {
			if ( completed ) {
				return;
			}
			completed = true;
			onFailure();
		}, 15000 );
		try {
			window.grecaptcha.ready( function () {
				if ( completed ) {
					return;
				}
				completed = true;
				window.clearTimeout( timeout );
				callback();
			} );
		} catch ( error ) {
			completed = true;
			window.clearTimeout( timeout );
			onFailure();
		}
	}

	function fieldIsRequired( field ) {
		var conditional = field && field.closest ? field.closest( '[data-sitefort-account-conditional="1"]' ) : null;
		if ( ! conditional ) {
			return true;
		}
		var form = formFor( field );
		var checkbox = form ? form.querySelector( 'input[name="createaccount"]' ) : null;
		return !! ( checkbox && checkbox.checked );
	}

	function initializeCheckoutConditions() {
		document.querySelectorAll( '[data-sitefort-account-conditional="1"]' ).forEach( function ( container ) {
			var form = formFor( container );
			var checkbox = form ? form.querySelector( 'input[name="createaccount"]' ) : null;
			if ( ! checkbox ) {
				container.hidden = true;
				return;
			}
			var update = function () {
				container.hidden = ! checkbox.checked;
				if ( ! checkbox.checked ) {
					setToken( form, '' );
				} else {
					initializeRecaptchaWidgets();
					initializeTurnstileWidgets();
				}
			};
			update();
			if ( checkbox.dataset.sitefortCaptchaConditionalBound !== '1' ) {
				checkbox.dataset.sitefortCaptchaConditionalBound = '1';
				checkbox.addEventListener( 'change', update );
			}
		} );
	}

	function resetWidget( provider, widget ) {
		try {
			if ( provider === 'turnstile' && typeof window.turnstile !== 'undefined' && typeof window.turnstile.reset === 'function' ) {
				window.turnstile.reset( widget );
			} else if ( provider.indexOf( 'recaptcha_v2' ) === 0 && typeof window.grecaptcha !== 'undefined' && typeof window.grecaptcha.reset === 'function' ) {
				window.grecaptcha.reset( widget );
			}
		} catch ( error ) {
			// The provider can remove its widget during a navigation or AJAX refresh.
		}
	}

	function scheduleTokenReset( form, provider, widget ) {
		window.setTimeout( function () {
			setToken( form, '' );
			form.removeAttribute( 'data-sitefort-captcha-ready' );
			if ( typeof widget !== 'undefined' && widget !== null ) {
				resetWidget( provider || '', widget );
			}
		}, 2000 );
	}

	function resumeSubmission( form, submitter, provider, widget ) {
		if ( ! form ) {
			return;
		}
		endVerification( form );
		clearFormError( form );
		form.setAttribute( 'data-sitefort-captcha-ready', '1' );
		if ( typeof form.requestSubmit === 'function' ) {
			try {
				form.requestSubmit( submitter && submitter.form === form ? submitter : undefined );
			} catch ( error ) {
				form.requestSubmit();
			}
		} else {
			var proxy = null;
			if ( submitter && submitter.name ) {
				proxy = document.createElement( 'input' );
				proxy.type = 'hidden';
				proxy.name = submitter.name;
				proxy.value = submitter.value || '';
				form.appendChild( proxy );
			}
			var event = new Event( 'submit', { bubbles: true, cancelable: true } );
			if ( form.dispatchEvent( event ) ) {
				form.submit();
			}
			if ( proxy && proxy.parentNode ) {
				proxy.parentNode.removeChild( proxy );
			}
		}
		scheduleTokenReset( form, provider, widget );
	}

	function bindVisibleFormReset( form, provider, widget ) {
		if ( ! form || form.dataset.sitefortCaptchaResetBound === '1' ) {
			return;
		}
		form.dataset.sitefortCaptchaResetBound = '1';
		form.addEventListener( 'submit', function ( event ) {
			var field = tokenField( form );
			if ( field && ! fieldIsRequired( field ) ) {
				return;
			}
			if ( ! field || ! field.value ) {
				event.preventDefault();
				showFormError( form, __("Complete the security verification before continuing.", 'sitefort') );
				return;
			}
			clearFormError( form );
			scheduleTokenReset( form, provider, widget );
		}, true );
	}

	function initializeRecaptchaWidgets() {
		if ( typeof window.grecaptcha === 'undefined' || typeof window.grecaptcha.render !== 'function' ) {
			return;
		}
		document.querySelectorAll( '.sitefort-recaptcha-v2-widget:not([data-sitefort-rendered]):not([data-sitefort-render-failed])' ).forEach( function ( container ) {
			if ( container.closest( '[hidden]' ) ) {
				return;
			}
			var form = formFor( container );
			if ( ! form ) {
				return;
			}
			var availableWidth = container.parentElement ? container.parentElement.clientWidth : container.clientWidth;
			try {
				container.dataset.sitefortWidget = String( window.grecaptcha.render( container, {
					sitekey: container.dataset.sitekey,
					size: availableWidth > 0 && availableWidth < 304 ? 'compact' : 'normal',
					callback: function ( token ) {
						clearFormError( form );
						setToken( form, token );
					},
					'expired-callback': function () { setToken( form, '' ); },
					'error-callback': function () {
						setToken( form, '' );
						showFormError( form, __("Security verification could not be completed. Please try again.", 'sitefort') );
					}
				} ) );
				container.dataset.sitefortRendered = '1';
			} catch ( error ) {
				container.dataset.sitefortRenderFailed = '1';
				showFormError( form, __("Security verification is not configured for this website. Please contact the site administrator.", 'sitefort') );
				return;
			}
			bindVisibleFormReset( form, 'recaptcha_v2_checkbox', Number( container.dataset.sitefortWidget ) );
		} );

		document.querySelectorAll( '.sitefort-recaptcha-v2-invisible:not([data-sitefort-rendered]):not([data-sitefort-render-failed])' ).forEach( function ( container ) {
			if ( container.closest( '[hidden]' ) ) {
				return;
			}
			var form = formFor( container );
			if ( ! form ) {
				return;
			}
			var pendingSubmitter = null;
			var executionTimeout = 0;
			var widget;
			try {
				widget = window.grecaptcha.render( container, {
					sitekey: container.dataset.sitekey,
					size: 'invisible',
					callback: function ( token ) {
						window.clearTimeout( executionTimeout );
						if ( form.dataset.sitefortCaptchaPending !== '1' ) {
							return;
						}
						setToken( form, token );
						resumeSubmission( form, pendingSubmitter, 'recaptcha_v2_invisible', widget );
					},
					'error-callback': function () {
						window.clearTimeout( executionTimeout );
						if ( form.dataset.sitefortCaptchaPending !== '1' ) {
							return;
						}
						verificationFailed( form, __("Security verification could not be completed. Please try again.", 'sitefort'), 'recaptcha_v2_invisible', widget );
					}
				} );
				container.dataset.sitefortRendered = '1';
			} catch ( error ) {
				container.dataset.sitefortRenderFailed = '1';
				showFormError( form, __("Security verification is not configured for this website. Please contact the site administrator.", 'sitefort') );
				return;
			}
			container.dataset.sitefortWidget = String( widget );
			if ( form.dataset.sitefortCaptchaBound !== '1' ) {
				form.dataset.sitefortCaptchaBound = '1';
				form.addEventListener( 'submit', function ( event ) {
					var field = tokenField( form );
					if ( field && ! fieldIsRequired( field ) ) {
						return;
					}
					if ( form.dataset.sitefortCaptchaReady === '1' ) {
						form.removeAttribute( 'data-sitefort-captcha-ready' );
						return;
					}
					event.preventDefault();
					if ( ! beginVerification( form ) ) {
						return;
					}
					pendingSubmitter = submitterFor( event, form );
					try {
						window.grecaptcha.execute( widget );
						executionTimeout = window.setTimeout( function () {
							verificationFailed( form, __("Security verification timed out. Please try again.", 'sitefort'), 'recaptcha_v2_invisible', widget );
						}, 20000 );
					} catch ( error ) {
						window.clearTimeout( executionTimeout );
						verificationFailed( form, __("Security verification could not start. Refresh the page and try again.", 'sitefort'), 'recaptcha_v2_invisible', widget );
					}
				}, true );
			}
		} );
	}

	function initializeTurnstileWidgets() {
		if ( typeof window.turnstile === 'undefined' || typeof window.turnstile.render !== 'function' ) {
			return;
		}
		document.querySelectorAll( '.sitefort-turnstile-widget:not([data-sitefort-rendered]):not([data-sitefort-render-failed])' ).forEach( function ( container ) {
			if ( container.closest( '[hidden]' ) ) {
				return;
			}
			var form = formFor( container );
			if ( ! form ) {
				return;
			}
			var widget;
			try {
				widget = window.turnstile.render( container, {
					sitekey: container.dataset.sitekey,
					action: container.dataset.action || 'login',
					callback: function ( token ) {
						clearFormError( form );
						setToken( form, token );
					},
					'expired-callback': function () { setToken( form, '' ); },
					'error-callback': function ( errorCode ) {
						setToken( form, '' );
						showFormError( form, turnstileErrorMessage( errorCode ) );
						return true;
					},
					'timeout-callback': function () {
						setToken( form, '' );
						showFormError( form, __("Security verification timed out. Please try again.", 'sitefort') );
						window.setTimeout( function () { resetWidget( 'turnstile', widget ); }, 250 );
					},
					'unsupported-callback': function () {
						showFormError( form, __("This browser cannot complete security verification. Please use a current browser.", 'sitefort') );
					}
				} );
				container.dataset.sitefortRendered = '1';
			} catch ( error ) {
				container.dataset.sitefortRenderFailed = '1';
				showFormError( form, __("Security verification is not configured for this website. Please contact the site administrator.", 'sitefort') );
				return;
			}
			container.dataset.sitefortWidget = String( widget );
			bindVisibleFormReset( form, 'turnstile', widget );
		} );
	}

	function bindRecaptchaV3Forms() {
		document.querySelectorAll( 'form' ).forEach( function ( form ) {
			var field = form.querySelector( '.sitefort-captcha-token[data-provider="recaptcha_v3"]' );
			if ( ! field || form.dataset.sitefortCaptchaBound === '1' ) {
				return;
			}
			form.dataset.sitefortCaptchaBound = '1';
			var pendingSubmitter = null;
			form.addEventListener( 'submit', function ( event ) {
				if ( ! fieldIsRequired( field ) ) {
					return;
				}
				if ( form.dataset.sitefortCaptchaReady === '1' ) {
					form.removeAttribute( 'data-sitefort-captcha-ready' );
					return;
				}
				event.preventDefault();
				if ( ! beginVerification( form ) ) {
					return;
				}
				pendingSubmitter = submitterFor( event, form );
				if ( typeof window.grecaptcha === 'undefined' || typeof window.grecaptcha.execute !== 'function' ) {
					verificationFailed( form, __("Security verification could not load. Check your connection or browser extensions and try again.", 'sitefort'), 'recaptcha_v3', null );
					return;
				}
				waitForRecaptchaReady( function () {
					var execution;
					try {
						execution = window.grecaptcha.execute( field.dataset.sitekey, { action: field.dataset.action || 'login' } );
					} catch ( error ) {
						verificationFailed( form, __("Security verification could not start. Refresh the page and try again.", 'sitefort'), 'recaptcha_v3', null );
						return;
					}
					if ( ! execution || typeof execution.then !== 'function' ) {
						verificationFailed( form, __("Security verification could not start. Refresh the page and try again.", 'sitefort'), 'recaptcha_v3', null );
						return;
					}
					var executionComplete = false;
					var executionTimeout = window.setTimeout( function () {
						if ( executionComplete ) {
							return;
						}
						executionComplete = true;
						verificationFailed( form, __("Security verification timed out. Please try again.", 'sitefort'), 'recaptcha_v3', null );
					}, 20000 );
					execution.then( function ( token ) {
						if ( executionComplete ) {
							return;
						}
						executionComplete = true;
						window.clearTimeout( executionTimeout );
						if ( ! token ) {
							verificationFailed( form, __("Security verification did not return a response. Please try again.", 'sitefort'), 'recaptcha_v3', null );
							return;
						}
						setToken( form, token );
						resumeSubmission( form, pendingSubmitter, 'recaptcha_v3', null );
					} ).catch( function () {
						if ( executionComplete ) {
							return;
						}
						executionComplete = true;
						window.clearTimeout( executionTimeout );
						verificationFailed( form, __("Security verification could not be completed. Please try again.", 'sitefort'), 'recaptcha_v3', null );
					} );
				}, function () {
					verificationFailed( form, __("Security verification did not become ready. Refresh the page and try again.", 'sitefort'), 'recaptcha_v3', null );
				} );
			}, true );
		} );
	}

	function initialize() {
		initializeCheckoutConditions();
		bindRecaptchaV3Forms();
		initializeRecaptchaWidgets();
		initializeTurnstileWidgets();
	}

	window.sitefortRecaptchaExplicitOnload = initializeRecaptchaWidgets;
	window.sitefortRecaptchaV2InvisibleOnload = initializeRecaptchaWidgets;
	window.sitefortTurnstileExplicitOnload = initializeTurnstileWidgets;

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', initialize );
	} else {
		initialize();
	}

	if ( typeof MutationObserver !== 'undefined' ) {
		var mutationQueued = false;
		new MutationObserver( function () {
			if ( mutationQueued ) {
				return;
			}
			mutationQueued = true;
			window.requestAnimationFrame( function () {
				mutationQueued = false;
				initialize();
			} );
		} ).observe( document.documentElement, { childList: true, subtree: true } );
	}
}() );
