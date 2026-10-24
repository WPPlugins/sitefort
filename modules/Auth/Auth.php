<?php

declare(strict_types=1);

namespace SiteFort\Modules\Auth;

use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\Module_Loader;
use SiteFort\Includes\RequestInput;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Modules\Hardening\Tweaks\PasswordChangeInterstitial;
use SiteFort\Modules\TwoFactor\EnrollmentStatus;
use SiteFort\Modules\TwoFactor\LoginInterstitial;
use SiteFort\Modules\TwoFactor\LoginSessionStore;
use SiteFort\Modules\TwoFactor\TwoFactor;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Coordinates ordered interactive-authentication challenges. */
final class Auth implements Module {

	private ?Hardening $hardening = null;
	private ?TwoFactor $two_factor = null;
	/** @var array<int,string> Exact session tokens issued during this request. */
	private static array $issued_tokens = [];

	public function __construct( string $plugin_name, string $version ) {}

	public function initialize( Module_Loader $loader ): void {
		$hardening = $loader->get_module( 'Hardening' );
		$two_factor = $loader->get_module( 'TwoFactor' );
		$this->hardening = $hardening instanceof Hardening ? $hardening : null;
		$this->two_factor = $two_factor instanceof TwoFactor ? $two_factor : null;
		$loader->add_filter( 'authenticate', $this, 'intercept_authentication', 100, 3 );
		$loader->add_action( 'set_logged_in_cookie', $this, 'capture_issued_session', 1, 6 );
		if ( is_multisite() ) {
			$loader->add_action( 'set_logged_in_cookie', null, [ \SiteFort\Modules\TwoFactor\SessionAssurance::class, 'capture' ], 5, 6 );
			$loader->add_action( 'admin_init', null, [ \SiteFort\Modules\TwoFactor\SessionAssurance::class, 'enforce' ], 1, 0 );
			$loader->add_action( 'template_redirect', null, [ \SiteFort\Modules\TwoFactor\SessionAssurance::class, 'enforce' ], 1, 0 );
			$loader->add_filter( 'rest_authentication_errors', null, [ \SiteFort\Modules\TwoFactor\SessionAssurance::class, 'rest_authentication' ], 101, 1 );
		}
		$loader->add_action( 'woocommerce_customer_reset_password', $this, 'intercept_woocommerce_reset_login', 1, 1 );
		$loader->add_filter( 'login_message', $this, 'render_login_notice', 10, 1 );
		$loader->add_action( 'woocommerce_before_customer_login_form', $this, 'render_woocommerce_login_notice', 10, 0 );
	}

	public function render_login_notice( $message ) {
		$notice = self::get_login_error_message();
		return '' === $notice ? $message : $message . '<div class="notice notice-error message" role="alert"><p>' . esc_html( $notice ) . '</p></div>';
	}

	public function render_woocommerce_login_notice(): void {
		$notice = self::get_login_error_message();
		if ( '' !== $notice && function_exists( 'wc_print_notice' ) ) {
			wc_print_notice( esc_html( $notice ), 'error' );
		}
	}

	private static function get_login_error_message(): string {
		switch ( sanitize_key( (string) RequestInput::scalar( INPUT_GET, 'sitefort_auth_error' ) ) ) {
			case 'expired':
				return __( 'Your sign-in session has expired. Sign in again to continue.', 'sitefort' );
			case 'too_many_attempts':
				return __( 'Too many incorrect verification codes. Sign in again to start a new verification.', 'sitefort' );
			default:
				return '';
		}
	}

	public function capture_issued_session( string $cookie, int $expire, int $expiration, int $user_id, string $scheme, string $token ): void {
		if ( $user_id > 0 && '' !== $token ) {
			self::$issued_tokens[ $user_id ] = $token;
		}
	}

	/** Replace WooCommerce's post-reset cookie login with 2FA when enrolled. */
	public function intercept_woocommerce_reset_login( \WP_User $user ): void {
		if ( ! $this->two_factor || empty( $this->two_factor->get_settings()['enabled'] ) ) {
			return;
		}
		$enrolled = LoginInterstitial::read_enrollment( $user->ID );
		if ( false === $enrolled ) {
			return;
		}

		$issued_token = self::$issued_tokens[ $user->ID ] ?? '';
		if ( '' !== $issued_token ) {
			\WP_Session_Tokens::get_instance( $user->ID )->destroy( $issued_token );
		}
		wp_clear_auth_cookie();
		if ( function_exists( 'WC' ) && WC()->session && is_callable( [ WC()->session, 'destroy_session' ] ) ) {
			WC()->session->destroy_session();
		}

		$redirect = function_exists( 'wc_get_page_permalink' ) ? wc_get_page_permalink( 'myaccount' ) : home_url( '/' );
		$challenge = is_wp_error( $enrolled ) ? $enrolled : $this->two_factor->get_login_interstitial()->prepare_challenge_session(
			$user->ID,
			$redirect,
			false,
			LoginInterstitial::get_user_method( $user->ID ),
			[ 'two_factor' ],
			'woo_reset',
			[],
			'',
			is_ssl()
		);
		if ( is_wp_error( $challenge ) ) {
			if ( function_exists( 'wc_add_notice' ) ) {
				wc_add_notice( $challenge->get_error_message(), 'error' );
			}
			wp_safe_redirect( $redirect );
			exit;
		}
		wp_safe_redirect( self::challenge_url( 'two_factor', (string) $challenge['token'] ) );
		exit;
	}

	/** @return \WP_User|\WP_Error|null */
	public function intercept_authentication( $user, $username, $password ) {
		if ( ! ( $user instanceof \WP_User ) || '' === (string) $username || '' === (string) $password ) {
			return $user;
		}
		if ( self::is_background_auth_request() ) {
			return $user;
		}

		$hardening_settings = $this->hardening ? (array) $this->hardening->get_settings() : [];
		$password_reason = empty( $hardening_settings ) ? null : PasswordChangeInterstitial::resolve_required_change_reason( $user, $hardening_settings );
		$two_factor_settings = $this->two_factor ? $this->two_factor->get_settings() : [];
		$interstitial = $this->two_factor ? $this->two_factor->get_login_interstitial() : null;
		$enrolled = ! empty( $two_factor_settings['enabled'] ) ? LoginInterstitial::read_enrollment( $user->ID ) : false;
		if ( is_wp_error( $enrolled ) ) {
			return $enrolled;
		}
		$requires_two_factor = true === $enrolled;
		$requires_captcha_step_up = $this->hardening ? $this->hardening->captcha_step_up_verification_required() : false;

		$reauth = self::request_flag( 'reauth' );
		$api_request = self::is_api_auth_request();
		if ( $requires_two_factor && ! $requires_captcha_step_up && ! $api_request && ! $password_reason && ! $reauth && $interstitial instanceof LoginInterstitial ) {
			if ( $interstitial->verify_remember_cookie( $user->ID ) ) {
				$interstitial->record_remembered_device( $user->ID );
				\SiteFort\Modules\TwoFactor\SessionAssurance::verified( (int) $user->ID );
				$requires_two_factor = false;
			}
		}

		$requires_setup = ! $requires_two_factor && ! empty( $two_factor_settings['enabled'] ) && EnrollmentStatus::setup_due( $user, $two_factor_settings );

		$steps = [];
		if ( $requires_captcha_step_up && ! $requires_two_factor ) {
			if ( ! is_email( $user->user_email ) ) {
				return new \WP_Error( 'captcha_failed', __( 'CAPTCHA verification failed. Please try again.', 'sitefort' ) );
			}
			$steps[] = 'captcha_email';
		}
		if ( $requires_two_factor ) {
			$steps[] = 'two_factor';
		} elseif ( $requires_setup ) {
			$steps[] = 'two_factor_setup';
		}
		if ( null !== $password_reason ) {
			$steps[] = 'password_change';
		}
		if ( empty( $steps ) ) {
			return $user;
		}
		if ( $api_request ) {
			if ( self::is_valid_application_password( $user, (string) $password ) && null === $password_reason ) {
				return $user;
			}
			return new \WP_Error(
				'sitefort_interactive_auth_required',
				__( 'This account requires interactive security verification. Use an Application Password for API access or sign in through the website.', 'sitefort' )
			);
		}
		if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
			return new \WP_Error(
				'sitefort_interactive_auth_required',
				__( 'Complete this sign-in through the website login form so the required security verification can run.', 'sitefort' )
			);
		}
		if ( headers_sent() ) {
			return new \WP_Error(
				'sitefort_auth_headers_sent',
				__( 'Secure verification could not start because the response had already begun. Use the standard website login form.', 'sitefort' )
			);
		}

		$source = self::detect_source();
		$redirect_to = self::requested_redirect( $source );
		$remember = self::request_flag( 'rememberme' );
		$secure_cookie = self::requires_secure_cookie( $user );
		if ( $secure_cookie && false !== strpos( $redirect_to, 'wp-admin' ) ) {
			$redirect_to = preg_replace( '|^http://|', 'https://', $redirect_to ) ?: $redirect_to;
		}
		$context = [
			'interim'  => self::request_flag( 'interim-login' ),
			'customize' => self::request_flag( 'customize-login' ),
			'reauth'   => $reauth,
		];

		if ( $requires_two_factor && $interstitial instanceof LoginInterstitial ) {
			$challenge = $interstitial->prepare_challenge_session(
				$user->ID,
				$redirect_to,
				$remember,
				LoginInterstitial::get_user_method( $user->ID ),
				$steps,
				$source,
				$context,
				(string) $password_reason,
				$secure_cookie
			);
			if ( is_wp_error( $challenge ) ) {
				return $challenge;
			}
			$token = (string) ( $challenge['token'] ?? '' );
		} else {
			$token = LoginSessionStore::create_auth( $user->ID, $redirect_to, $remember, 'none', $steps, $source, $context, (string) $password_reason, $secure_cookie );
		}

		if ( '' === $token ) {
			return new \WP_Error( 'sitefort_auth_session_unavailable', __( 'Secure sign-in could not be prepared. Please try again.', 'sitefort' ) );
		}

		wp_safe_redirect( self::challenge_url( (string) $steps[0], $token ) );
		exit;
	}

	/** Complete a verified step, route to the next, or finalize. */
	public static function complete_and_continue( string $token, string $step ): void {
		$session = LoginSessionStore::complete_step( $token, $step );
		if ( ! is_array( $session ) ) {
			self::redirect_to_login( 'expired' );
		}
		$next = (string) ( $session['current_step'] ?? '' );
		if ( '' !== $next ) {
			wp_safe_redirect( self::challenge_url( $next, $token ) );
			exit;
		}
		self::finalize( $token );
	}

	public static function finalize( string $token ): void {
		global $wpdb;

		$session = LoginSessionStore::claim_finalization( $token );
		if ( ! is_array( $session ) ) {
			self::redirect_to_login( 'expired' );
		}
		$user = get_userdata( (int) $session['user_id'] );
		if ( ! ( $user instanceof \WP_User ) ) {
			LoginSessionStore::delete( $token );
			self::redirect_to_login( 'expired' );
		}

		if ( array_intersect( [ 'two_factor', 'two_factor_setup' ], (array) ( $session['completed'] ?? [] ) ) ) {
			\SiteFort\Modules\TwoFactor\SessionAssurance::verified( (int) $user->ID );
		}
		wp_set_auth_cookie( $user->ID, ! empty( $session['remember'] ), ! empty( $session['secure_cookie'] ) );
		wp_set_current_user( $user->ID );
		do_action( 'sitefort_auth_before_login_finalized', $user, $session );
		if ( ! empty( $user->user_activation_key ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Mirrors wp_signon for this user.
			$wpdb->update( $wpdb->users, [ 'user_activation_key' => '' ], [ 'ID' => $user->ID ], [ '%s' ], [ '%d' ] );
		}
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core lifecycle event.

		$redirect_to = (string) ( $session['redirect_to'] ?? admin_url() );
		$source = (string) ( $session['source'] ?? 'core' );
		LoginSessionStore::delete( $token );

		if ( 'woocommerce' === $source || 'woo_reset' === $source ) {
			$fallback = function_exists( 'wc_get_page_permalink' ) ? wc_get_page_permalink( 'myaccount' ) : home_url( '/' );
			$redirect_to = apply_filters( 'woocommerce_login_redirect', $redirect_to, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WooCommerce compatibility filter.
			wp_safe_redirect( wp_validate_redirect( $redirect_to, $fallback ) );
			exit;
		}

		$requested = $redirect_to;
		$redirect_to = apply_filters( 'login_redirect', $redirect_to, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core login compatibility filter.
		if ( ! empty( $session['interim'] ) ) {
			$context = isset( $session['context'] ) && is_array( $session['context'] ) ? $session['context'] : [];
			$GLOBALS['interim_login'] = 'success';
			if ( ! empty( $context['customize'] ) ) {
				wp_enqueue_script( 'customize-base' );
			}
			login_header( '', '<p class="message">' . esc_html__( 'You have logged in successfully.', 'sitefort' ) . '</p>' );
			echo '</div>';
			do_action( 'login_footer' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core login lifecycle event.
			if ( ! empty( $context['customize'] ) ) {
				$script = "setTimeout(function(){new wp.customize.Messenger({url:" . wp_json_encode( wp_customize_url() ) . ",channel:'login'}).send('login')},1000);";
				wp_print_inline_script_tag( $script );
			}
			echo '</body></html>';
			exit;
		}

		if ( $user->has_cap( 'manage_options' ) ) {
			$interval = (int) apply_filters( 'admin_email_check_interval', 6 * MONTH_IN_SECONDS ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core login compatibility filter.
			if ( $interval > 0 && time() > (int) \get_option( 'admin_email_lifespan' ) ) {
				$redirect_to = add_query_arg(
					[ 'action' => 'confirm_admin_email', 'wp_lang' => get_user_locale( $user ), 'redirect_to' => $redirect_to ],
					site_url( 'wp-login.php', 'login_post' )
				);
			}
		}

		if ( '' === $redirect_to || 'wp-admin/' === $redirect_to || admin_url() === $redirect_to ) {
			if ( is_multisite() && ! get_active_blog_for_user( $user->ID ) && ! is_super_admin( $user->ID ) ) {
				$redirect_to = user_admin_url();
			} elseif ( is_multisite() && ! $user->has_cap( 'read' ) ) {
				$redirect_to = get_dashboard_url( $user->ID );
			} elseif ( ! $user->has_cap( 'edit_posts' ) ) {
				$redirect_to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url( '/' );
			}
		}
		wp_safe_redirect( wp_validate_redirect( $redirect_to, admin_url() ) );
		exit;
	}

	public static function challenge_url( string $step, string $token ): string {
		$actions = [
			'captcha_email'    => 'sitefort_captcha_email',
			'two_factor'       => 'sitefort_2fa',
			'two_factor_setup' => 'sitefort_2fa_setup',
			'two_factor_reset' => 'sitefort_2fa_reset',
		];
		$action = $actions[ $step ] ?? 'sitefort_password_change';
		return add_query_arg( [ 'action' => $action, 'token' => $token ], site_url( 'wp-login.php', 'login_post' ) );
	}

	private static function detect_source(): string {
		$nonce = self::request_scalar( 'woocommerce-login-nonce' );
		if ( '' === $nonce && self::request_flag( 'login' ) && '' !== self::request_scalar( 'username' ) ) {
			$nonce = self::request_scalar( '_wpnonce' );
		}
		return '' !== $nonce && wp_verify_nonce( $nonce, 'woocommerce-login' ) ? 'woocommerce' : 'core';
	}

	private static function requested_redirect( string $source ): string {
		if ( 'woocommerce' === $source ) {
			$fallback = function_exists( 'wc_get_page_permalink' ) ? wc_get_page_permalink( 'myaccount' ) : home_url( '/' );
			$requested = self::request_raw_scalar( 'redirect' );
			if ( '' === $requested && function_exists( 'wc_get_raw_referer' ) ) {
				$requested = (string) wc_get_raw_referer();
			}
			return wp_validate_redirect( remove_query_arg( [ 'wc_error', 'password-reset' ], $requested ), $fallback );
		}
		return wp_validate_redirect( self::request_raw_scalar( 'redirect_to' ), admin_url() );
	}

	private static function requires_secure_cookie( \WP_User $user ): bool {
		return is_ssl() || (bool) get_user_option( 'use_ssl', $user->ID );
	}

	private static function is_background_auth_request(): bool {
		return ( defined( 'DOING_CRON' ) && DOING_CRON )
			|| ( defined( 'WP_CLI' ) && WP_CLI );
	}

	private static function is_api_auth_request(): bool {
		return ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST );
	}

	private static function is_valid_application_password( \WP_User $user, string $password ): bool {
		if ( ! class_exists( 'WP_Application_Passwords' ) || ! function_exists( 'wp_is_application_passwords_available_for_user' ) || ! wp_is_application_passwords_available_for_user( $user ) ) {
			return false;
		}
		$normalized = preg_replace( '/[^a-z\d]/i', '', $password );
		if ( ! is_string( $normalized ) || ! preg_match( '/^[a-zA-Z0-9]{24}$/', $normalized ) ) {
			return false;
		}
		foreach ( \WP_Application_Passwords::get_user_application_passwords( $user->ID ) as $item ) {
			$hash = isset( $item['password'] ) ? (string) $item['password'] : '';
			if ( '' !== $hash && \WP_Application_Passwords::check_password( $normalized, $hash ) ) {
				return true;
			}
		}
		return false;
	}

	private static function request_flag( string $key ): bool {
		$value = strtolower( self::request_scalar( $key ) );
		return ! in_array( $value, [ '', '0', 'false', 'no' ], true );
	}

	private static function request_scalar( string $key ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Routing reads are unslashed and sanitized immediately below.
		$value = $_REQUEST[ $key ] ?? '';
		return is_scalar( $value ) ? sanitize_text_field( wp_unslash( (string) $value ) ) : '';
	}

	private static function request_raw_scalar( string $key ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Redirects are unslashed below and constrained by wp_validate_redirect before storage.
		$value = $_REQUEST[ $key ] ?? '';
		if ( ! is_scalar( $value ) ) {
			return '';
		}
		$value = str_replace( "\0", '', wp_unslash( (string) $value ) );
		$value = preg_replace( '/[\x00-\x1F\x7F]/', '', $value );
		return is_string( $value ) ? trim( $value ) : '';
	}

	private static function redirect_to_login( string $error ): void {
		wp_safe_redirect( add_query_arg( 'sitefort_auth_error', sanitize_key( $error ), wp_login_url() ) );
		exit;
	}
}
