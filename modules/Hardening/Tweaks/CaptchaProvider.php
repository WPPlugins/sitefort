<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening\Tweaks;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Includes\IpDetector;
use SiteFort\Modules\Hardening\CaptchaTelemetry;

/** CAPTCHA rendering and request validation. */
class CaptchaProvider {

    /**
     * Hardening module settings.
     *
     * @var array
     */
    private array $settings;

	private bool $request_checked = false;
	private ?\WP_Error $request_error = null;
	private bool $step_up_verification_required = false;
	private string $request_surface = 'core_login';

    /**
     * @param array $settings The full hardening settings array.
     */
    public function __construct( array $settings ) {
        $this->settings = $settings;
    }

    /**
     * Whether the CAPTCHA integration is fully configured and enabled.
     *
     * Requires both a site key and a secret key to be present.
     *
     * @return bool
     */
    public function is_enabled(): bool {
        if ( empty( $this->settings['captcha_enabled'] ) ) {
            return false;
        }

        if ( empty( $this->settings['captcha_site_key'] ) || empty( $this->get_secret_key() ) ) {
            return false;
        }

        return true;
    }

    /**
     * Get the active CAPTCHA provider name.
     *
     * @return string 'recaptcha_v2_checkbox', 'recaptcha_v2_invisible', 'recaptcha_v3', or 'turnstile'.
     */
    public function get_provider(): string {
        $provider = (string) ( $this->settings['captcha_provider'] ?? 'recaptcha_v3' );

        if ( $provider === 'recaptcha_v2' ) {
            return 'recaptcha_v2_checkbox';
        }

        if ( ! in_array( $provider, [ 'recaptcha_v2_checkbox', 'recaptcha_v2_invisible', 'recaptcha_v3', 'turnstile' ], true ) ) {
            return 'recaptcha_v3';
        }

        return $provider;
    }

    /**
     * Verify a CAPTCHA token with the remote provider API.
     *
     * @param string $token The CAPTCHA response token from the client.
     * @param string $ip    The remote IP address of the user.
	 * @return array{success: bool, score: float|null, action: string|null, hostname: string|null, error_codes: array, failure_type:string}
     */
	public function verify( string $token, string $ip ): array {
        $secret = $this->get_secret_key();
        if ( $secret === '' ) {
            return [
                'success'     => false,
                'score'       => null,
                'action'      => null,
				'hostname'    => null,
                'error_codes' => [ 'missing-secret' ],
				'failure_type' => 'configuration',
            ];
        }

        if ( $this->get_provider() === 'turnstile' ) {
            $url = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
        } else {
            $url = 'https://www.google.com/recaptcha/api/siteverify';
        }

        $body = [
            'secret'   => $secret,
            'response' => $token,
            'remoteip' => $ip,
        ];

        $response = wp_remote_post( $url, [
            'body'      => $body,
            'timeout'   => 10,
            'sslverify' => true,
        ] );

        // Network / HTTP error.
        if ( is_wp_error( $response ) ) {
            return [
                'success'     => false,
                'score'       => null,
                'action'      => null,
				'hostname'    => null,
                'error_codes' => [ $response->get_error_message() ],
				'failure_type' => 'unavailable',
            ];
        }

        $status_code = wp_remote_retrieve_response_code( $response );
        $body_raw    = wp_remote_retrieve_body( $response );
        $data        = json_decode( $body_raw, true );

        if ( $status_code !== 200 || ! is_array( $data ) ) {
            return [
                'success'     => false,
                'score'       => null,
                'action'      => null,
				'hostname'    => null,
                'error_codes' => [ 'invalid-response' ],
				'failure_type' => 'unavailable',
            ];
        }

        $success     = ! empty( $data['success'] );
        $score       = isset( $data['score'] ) ? (float) $data['score'] : null;
        $action      = isset( $data['action'] ) ? (string) $data['action'] : null;
		$hostname    = isset( $data['hostname'] ) ? strtolower( rtrim( (string) $data['hostname'], '.' ) ) : null;
        $error_codes = isset( $data['error-codes'] ) && is_array( $data['error-codes'] )
            ? $data['error-codes']
            : [];

        return [
            'success'     => $success,
            'score'       => $score,
            'action'      => $action,
			'hostname'    => $hostname,
			'error_codes' => $error_codes,
			'failure_type' => $success ? '' : 'rejected',
        ];
    }

	/**
	 * Match provider responses against WordPress' configured public and core hosts.
	 * Split-domain installations may legitimately serve wp-admin/wp-login.php from
	 * site_url() while front-end account forms use home_url().
	 */
	public static function hostname_matches_site( ?string $hostname ): bool {
		$candidate = is_string( $hostname ) ? strtolower( rtrim( trim( $hostname ), '.' ) ) : '';
		if ( '' === $candidate ) {
			return false;
		}

		$allowed = [];
		foreach ( [ home_url( '/' ), site_url( '/' ) ] as $url ) {
			$host = strtolower( rtrim( (string) wp_parse_url( $url, PHP_URL_HOST ), '.' ) );
			if ( '' !== $host ) {
				$allowed[] = $host;
			}
		}

		foreach ( array_unique( $allowed ) as $host ) {
			if ( hash_equals( $host, $candidate ) ) {
				return true;
			}
		}
		return false;
	}

	public function is_test_mode(): bool {
		return ! empty( $this->settings['captcha_test_mode'] );
	}

	public function allows_step_up_verification(): bool {
		return 'email' === (string) ( $this->settings['captcha_failure_mode'] ?? 'email' );
	}

	public function requires_step_up_verification(): bool {
		return $this->step_up_verification_required;
	}

	public function register_shortcodes(): void {
		add_shortcode( 'sitefort_captcha', [ $this, 'render_shortcode' ] );
	}

	/** @param array<string,mixed> $attributes */
	public function render_shortcode( array $attributes = [] ): string {
		$attributes = shortcode_atts( [ 'action' => 'login' ], $attributes, 'sitefort_captcha' );
		ob_start();
		$this->render_for_surface( (string) $attributes['action'], 'custom' );
		return (string) ob_get_clean();
	}

	/**
	 * Filter API for custom form processors.
	 *
	 * `apply_filters( 'sitefort_validate_captcha', true, 'login', 'custom' )`
	 * returns true or a WP_Error and never requires callers to access internals.
	 *
	 * @param bool|\WP_Error $result Existing integration result.
	 * @return bool|\WP_Error
	 */
	public function filter_custom_validation( $result, $action = 'login', $surface = 'custom' ) {
		if ( $result instanceof \WP_Error ) {
			return $result;
		}
		$error = $this->validate_current_request( (string) $action, (string) $surface );
		return $error instanceof \WP_Error ? $error : true;
	}

    /**
     * Resolve CAPTCHA secret from runtime settings or secure storage.
     */
    private function get_secret_key(): string {
        $inline = trim( (string) ( $this->settings['captcha_secret_key'] ?? '' ) );
        if ( $inline !== '' ) {
            return $inline;
        }
        if ( class_exists( '\\SiteFort\\Modules\\Hardening\\Hardening' ) ) {
            return \SiteFort\Modules\Hardening\Hardening::get_captcha_secret( $this->get_provider() );
        }
        return '';
    }

    /**
     * Determine if the score indicates a human visitor.
     *
     * Only applicable to reCAPTCHA v3 which returns a 0.0-1.0 score.
     *
     * @param float $score The score returned from reCAPTCHA v3.
     * @return bool
     */
    public function is_human( float $score ): bool {
        $threshold = (float) ( $this->settings['captcha_threshold'] ?? 0.5 );

        return $score >= $threshold;
    }

    /**
     * Enqueue the appropriate CAPTCHA JavaScript on the login page.
     *
     * Hooked to `login_enqueue_scripts`.
     *
     * @return void
     */
    public function enqueue_login_scripts(): void {
        $site_key = $this->settings['captcha_site_key'] ?? '';

        if ( empty( $site_key ) ) {
            return;
        }

        $this->enqueue_login_styles();
		$this->enqueue_runtime_script();

        $provider = $this->get_provider();

        if ( $provider === 'turnstile' ) {
			$this->enqueue_turnstile_scripts();
        } elseif ( $provider === 'recaptcha_v2_checkbox' ) {
			$this->enqueue_recaptcha_v2_scripts();
        } elseif ( $provider === 'recaptcha_v2_invisible' ) {
			$this->enqueue_recaptcha_v2_invisible_scripts();
        } else {
			$this->enqueue_recaptcha_scripts( $site_key );
        }
    }

	/**
	 * Give visible CAPTCHA widgets enough room on the WordPress login screen.
	 *
	 * @param string[] $classes Login page body classes.
	 * @param string   $action  Current login action.
	 * @return string[]
	 */
	public function add_login_body_class( array $classes, string $action ): array {
		$protects_action = ( 'login' === $action && ! empty( $this->settings['captcha_wordpress_login'] ) )
			|| ( 'register' === $action && ! empty( $this->settings['captcha_wordpress_registration'] ) );
		if (
			$protects_action
			&& in_array( $this->get_provider(), [ 'recaptcha_v2_checkbox', 'turnstile' ], true )
		) {
			$classes[] = 'sitefort-login-visible-captcha';
		}

		return array_values( array_unique( $classes ) );
	}

	public function enqueue_woocommerce_scripts(): void {
		if ( is_user_logged_in() ) {
			return;
		}
		$account = ! empty( $this->settings['captcha_woocommerce_login'] ) || ! empty( $this->settings['captcha_woocommerce_registration'] );
		$checkout = ! empty( $this->settings['captcha_woocommerce_checkout'] );
		$post = is_singular() ? get_post() : null;
		$custom = $post instanceof \WP_Post && has_shortcode( (string) $post->post_content, 'sitefort_captcha' );
		if ( ( $account && function_exists( 'is_account_page' ) && is_account_page() )
			|| ( $checkout && function_exists( 'is_checkout' ) && is_checkout() )
			|| $custom ) {
			$this->enqueue_login_scripts();
		}
	}

	public function extend_csp_directives( array $directives ): array {
		$origins = 'turnstile' === $this->get_provider()
			? [ 'https://challenges.cloudflare.com' ]
			: [ 'https://www.google.com', 'https://www.gstatic.com', 'https://recaptcha.google.com' ];

		return self::append_csp_origins( $directives, $origins );
	}

	public static function extend_integration_admin_csp_directives( array $directives ): array {
		$origins = [ 'https://challenges.cloudflare.com', 'https://www.google.com', 'https://www.gstatic.com', 'https://recaptcha.google.com' ];

		return self::append_csp_origins( $directives, $origins );
	}

	/**
	 * @param array<string,string> $directives
	 * @param array<int,string>    $origins
	 * @return array<string,string>
	 */
	private static function append_csp_origins( array $directives, array $origins ): array {
		foreach ( [ 'script-src', 'connect-src', 'frame-src' ] as $directive ) {
			$current = isset( $directives[ $directive ] ) ? preg_split( '/\s+/', trim( (string) $directives[ $directive ] ) ) : [ "'self'" ];
			$directives[ $directive ] = implode( ' ', array_values( array_unique( array_merge( is_array( $current ) ? $current : [], $origins ) ) ) );
		}
		if ( isset( $directives['script-src-elem'] ) ) {
			$current = preg_split( '/\s+/', trim( (string) $directives['script-src-elem'] ) );
			$directives['script-src-elem'] = implode( ' ', array_values( array_unique( array_merge( is_array( $current ) ? $current : [], $origins ) ) ) );
		}
		return $directives;
	}

    /**
     * Render a hidden input field in the login form.
     *
     * Hooked to `login_form` action.
     *
     * @return void
     */
	public function render_captcha_field(): void {
		if ( ! empty( $this->settings['captcha_wordpress_login'] ) ) {
			$this->render_for_surface( 'login', 'core_login' );
		}
	}

	public function render_woocommerce_login_field(): void {
		if ( ! empty( $this->settings['captcha_woocommerce_login'] ) ) {
			$this->render_for_surface( 'login', 'woo_login' );
		}
	}

	public function render_wordpress_registration_field(): void {
		if ( ! empty( $this->settings['captcha_wordpress_registration'] ) ) {
			$this->render_for_surface( 'register', 'core_registration' );
		}
	}

	public function render_woocommerce_registration_field(): void {
		if ( ! empty( $this->settings['captcha_woocommerce_registration'] ) ) {
			$this->render_for_surface( 'register', 'woo_registration' );
		}
	}

	public function render_woocommerce_checkout_field( $checkout = null ): void {
		if ( is_user_logged_in() || empty( $this->settings['captcha_woocommerce_checkout'] ) ) {
			return;
		}
		$registration_required = is_object( $checkout )
			&& is_callable( [ $checkout, 'is_registration_required' ] )
			&& $checkout->is_registration_required();
		if ( ! $registration_required ) {
			echo '<div class="sitefort-captcha-checkout-account" data-sitefort-account-conditional="1" hidden>';
		}
		$this->render_for_surface( 'checkout', 'woo_checkout' );
		if ( ! $registration_required ) {
			echo '</div>';
		}
	}

	public function render_for_surface( string $action, string $surface = 'custom' ): void {
		// Woo login shortcodes can render outside the account endpoint after
		// wp_enqueue_scripts; footer scripts may still be enqueued safely here.
		$this->enqueue_login_scripts();
		$provider = $this->get_provider();
		$site_key = (string) ( $this->settings['captcha_site_key'] ?? '' );
		$action = self::normalize_action( $action );
		$surface = self::normalize_surface( $surface );

		if ( $provider === 'turnstile' ) {
			echo '<div class="sitefort-login-captcha sitefort-login-captcha--turnstile">';
			echo '<div class="sitefort-turnstile-widget" data-sitekey="' . esc_attr( $site_key ) . '" data-action="' . esc_attr( $action ) . '"></div>';
			echo '</div>';
			$this->render_hidden_token_field( $action, $surface );
		} elseif ( $provider === 'recaptcha_v2_checkbox' ) {
			echo '<div class="sitefort-login-captcha sitefort-login-captcha--recaptcha-v2">';
			echo '<div class="sitefort-recaptcha-v2-widget" data-sitekey="' . esc_attr( $site_key ) . '" data-action="' . esc_attr( $action ) . '"></div>';
			echo '</div>';
			$this->render_hidden_token_field( $action, $surface );
		} elseif ( $provider === 'recaptcha_v2_invisible' ) {
			echo '<div class="sitefort-recaptcha-v2-invisible" data-sitekey="' . esc_attr( $site_key ) . '" data-action="' . esc_attr( $action ) . '"></div>';
			$this->render_hidden_token_field( $action, $surface );
		} else {
			$this->render_hidden_token_field( $action, $surface );
        }
    }

    /**
     * Print the hidden token field used by all CAPTCHA providers.
     */
    private function render_hidden_token_field( string $action, string $surface ): void {
		echo '<input type="hidden" name="sitefort_captcha_token" class="sitefort-captcha-token" data-provider="' . esc_attr( $this->get_provider() ) . '" data-sitekey="' . esc_attr( (string) ( $this->settings['captcha_site_key'] ?? '' ) ) . '" data-action="' . esc_attr( $action ) . '" data-surface="' . esc_attr( $surface ) . '" value="" />';
    }

	private function enqueue_runtime_script(): void {
		$path = SITEFORT_PLUGIN_DIR . 'assets/captcha-runtime.js';
		wp_enqueue_script( 'sitefort-captcha-runtime', SITEFORT_PLUGIN_URL . 'assets/captcha-runtime.js', [ 'wp-i18n' ], file_exists( $path ) ? (string) filemtime( $path ) : SITEFORT_VERSION, true );
		wp_set_script_translations( 'sitefort-captcha-runtime', 'sitefort', SITEFORT_PLUGIN_DIR . 'languages' );
	}

    /**
     * Validate the CAPTCHA token during authentication.
     *
     * Hooked to the `authenticate` filter at priority 20.
     *
     * @param \WP_User|\WP_Error|null $user     The authenticated user object, error, or null.
     * @param string                  $username  The submitted username.
     * @param string                  $password  The submitted password.
     * @return \WP_User|\WP_Error
     */
	public function check_login( $user, string $username, string $password ) {
		if ( empty( $username ) || empty( $password ) || ! $this->is_browser_login_request() ) {
			return $user;
		}
		$is_woocommerce = $this->is_woocommerce_login_request();
		if ( $is_woocommerce && empty( $this->settings['captcha_woocommerce_login'] ) ) {
			return $user;
		}
		if ( ! $is_woocommerce && empty( $this->settings['captcha_wordpress_login'] ) ) {
			return $user;
		}
		$surface = $is_woocommerce ? 'woo_login' : 'core_login';
		$this->check_current_request( 'login', $surface );
		// Core may replace early authentication errors, so enforcement runs again at priority 99.
		return $user;
    }

	public function enforce_login_result( $user ) {
		if ( $this->request_checked && $this->request_error instanceof \WP_Error ) {
			if ( $this->allows_step_up_verification() && $user instanceof \WP_User ) {
				$this->step_up_verification_required = true;
				CaptchaTelemetry::record( $this->get_provider(), $this->request_surface, 'verification_required' );
				return $user;
			}
			return $this->request_error;
		}
		return $user;
	}

	public function check_woocommerce_login( $errors, string $username, string $password ) {
		if ( '' === $username || '' === $password || empty( $this->settings['captcha_woocommerce_login'] ) ) {
			return $errors;
		}
		$this->check_current_request( 'login', 'woo_login' );
		if ( $this->request_error instanceof \WP_Error ) {
			// Step-up verification can only be selected after core proves the
			// password. Let Woo call wp_signon so enforce_login_result() sees it.
			if ( $this->allows_step_up_verification() ) {
				return $errors;
			}
			do_action( 'wp_login_failed', $username, $this->request_error ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Woo stops before wp_signon, so emit core's failure lifecycle exactly once.
			if ( $errors instanceof \WP_Error ) {
				$errors->add( $this->request_error->get_error_code(), $this->request_error->get_error_message() );
				return $errors;
			}
			return $this->request_error;
		}
		return $errors;
	}

	public function check_wordpress_registration( $errors ) {
		if ( empty( $this->settings['captcha_wordpress_registration'] )
			|| ! ( $errors instanceof \WP_Error )
			|| ! $this->is_wordpress_registration_request() ) {
			return $errors;
		}
		$error = $this->validate_current_request( 'register', 'core_registration' );
		if ( $error instanceof \WP_Error ) {
			$errors->add( $error->get_error_code(), $error->get_error_message() );
		}
		return $errors;
	}

	public function render_multisite_signup_field( $errors = null ): void {
		if ( empty( $this->settings['captcha_wordpress_registration'] ) ) {
			return;
		}
		$message = $errors instanceof \WP_Error ? $errors->get_error_message( 'sitefort_captcha' ) : '';
		if ( '' !== $message ) {
			echo '<p class="error">' . esc_html( $message ) . '</p>';
		}
		$this->render_for_surface( 'register', 'core_registration' );
	}

	/** Only the visitor signup step; admin user creation and the later blog step reuse this filter. */
	public function check_multisite_signup( $result ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core signup carries its own nonce; this only reads the step name.
		$stage = isset( $_POST['stage'] ) && is_scalar( $_POST['stage'] ) ? sanitize_key( wp_unslash( (string) $_POST['stage'] ) ) : '';
		if ( empty( $this->settings['captcha_wordpress_registration'] ) || is_admin() || 'validate-user-signup' !== $stage
			|| ! is_array( $result ) || ! ( ( $result['errors'] ?? null ) instanceof \WP_Error ) ) {
			return $result;
		}
		$error = $this->validate_current_request( 'register', 'core_registration' );
		if ( $error instanceof \WP_Error ) {
			$result['errors']->add( 'sitefort_captcha', $error->get_error_message() );
		}
		return $result;
	}

	public function check_woocommerce_registration( $errors ) {
		if ( empty( $this->settings['captcha_woocommerce_registration'] ) || ! ( $errors instanceof \WP_Error ) ) {
			return $errors;
		}
		$error = $this->validate_current_request( 'register', 'woo_registration' );
		if ( $error instanceof \WP_Error ) {
			$errors->add( $error->get_error_code(), $error->get_error_message() );
		}
		return $errors;
	}

	public function check_woocommerce_checkout_registration( array $data, \WP_Error $errors ): void {
		if ( empty( $this->settings['captcha_woocommerce_checkout'] ) || is_user_logged_in() ) {
			return;
		}
		$registration_required = function_exists( 'WC' ) && WC()->checkout() && WC()->checkout()->is_registration_required();
		if ( ! $registration_required && empty( $data['createaccount'] ) ) {
			return;
		}
		$error = $this->validate_current_request( 'checkout', 'woo_checkout' );
		if ( $error instanceof \WP_Error ) {
			$errors->add( $error->get_error_code(), $error->get_error_message() );
		}
	}

	public function validate_current_request( string $action = 'login', string $surface = 'custom' ): ?\WP_Error {
		$this->check_current_request( $action, $surface );
		return $this->request_error;
	}

	private function check_current_request( string $action = 'login', string $surface = 'core_login' ): void {
		if ( $this->request_checked ) {
			return;
		}
		$action = self::normalize_action( $action );
		$surface = self::normalize_surface( $surface );
		$required = (bool) apply_filters( 'sitefort_captcha_required', true, $action, $surface );
		if ( ! $required ) {
			return;
		}
		$this->request_checked = true;
		$this->request_surface = $surface;

		// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Provider verifies this one-time token remotely; the scalar is unslashed and sanitized immediately below.
		$raw = $_POST['sitefort_captcha_token'] ?? '';
		$token = is_scalar( $raw ) ? trim( wp_unslash( (string) $raw ) ) : '';
		$maximum_token_length = 'turnstile' === $this->get_provider() ? 2048 : 8192;
		if ( '' === $token || strlen( $token ) > $maximum_token_length ) {
			CaptchaTelemetry::record( $this->get_provider(), $surface, $this->is_test_mode() ? 'test_blocked' : 'blocked' );
			if ( ! $this->is_test_mode() ) {
				$this->request_error = $this->captcha_error();
			}
			return;
		}

		$result = $this->verify( $token, IpDetector::get_ip() );
		$valid = ! empty( $result['success'] )
			&& self::hostname_matches_site( is_string( $result['hostname'] ?? null ) ? $result['hostname'] : null );
		if ( $valid && in_array( $this->get_provider(), [ 'recaptcha_v3', 'turnstile' ], true ) ) {
			$valid = is_string( $result['action'] ) && hash_equals( $action, $result['action'] );
		}
		if ( $valid && 'recaptcha_v3' === $this->get_provider() ) {
			$valid = null !== $result['score'] && $this->is_human( (float) $result['score'] );
		}

		$score = isset( $result['score'] ) && is_numeric( $result['score'] ) ? (float) $result['score'] : null;
		$provider_error = in_array( (string) ( $result['failure_type'] ?? '' ), [ 'unavailable', 'configuration' ], true );
		if ( $this->is_test_mode() ) {
			CaptchaTelemetry::record( $this->get_provider(), $surface, $valid ? 'test_passed' : ( $provider_error ? 'provider_error' : 'test_blocked' ), $score );
			return;
		}
		if ( $valid ) {
			CaptchaTelemetry::record( $this->get_provider(), $surface, 'passed', $score );
			return;
		}
		$outcome = $provider_error ? 'provider_error' : 'blocked';
		CaptchaTelemetry::record( $this->get_provider(), $surface, $outcome, $score );
		$this->request_error = $this->captcha_error();
	}

	private function captcha_error(): \WP_Error {
		return new \WP_Error( 'captcha_failed', __( 'CAPTCHA verification failed. Please try again.', 'sitefort' ) );
	}

	private function is_browser_login_request(): bool {
		if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return false;
		}
		// Continuation forms are already authorized and do not need another CAPTCHA.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Exact action routing only.
		$action = isset( $_REQUEST['action'] ) && is_scalar( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( (string) $_REQUEST['action'] ) ) : '';
		return ! in_array( $action, [ 'sitefort_2fa', 'sitefort_2fa_setup', 'sitefort_password_change', 'sitefort_captcha_email' ], true );
	}

	private function is_woocommerce_login_request(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The scalar is unslashed and sanitized immediately below, then verified.
		$raw = $_REQUEST['woocommerce-login-nonce'] ?? ( $_REQUEST['_wpnonce'] ?? '' );
		$nonce = is_scalar( $raw ) ? sanitize_text_field( wp_unslash( (string) $raw ) ) : '';
		if ( '' === $nonce ) {
			return false;
		}
		$verified = wp_verify_nonce( $nonce, 'woocommerce-login' );
		return false !== $verified;
	}

	private function is_wordpress_registration_request(): bool {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_scalar( $_SERVER['REQUEST_METHOD'] )
			? strtoupper( sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_METHOD'] ) ) )
			: '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Core registration has no nonce; the scalar is unslashed and sanitized immediately below.
		$raw_action = $_REQUEST['action'] ?? '';
		$action = is_scalar( $raw_action ) ? sanitize_key( wp_unslash( (string) $raw_action ) ) : '';
		return 'POST' === $method && 'register' === $action;
	}

	private static function normalize_action( string $action ): string {
		$action = sanitize_key( $action );
		return in_array( $action, [ 'login', 'register', 'checkout' ], true ) ? $action : 'login';
	}

	private static function normalize_surface( string $surface ): string {
		$surface = sanitize_key( $surface );
		return in_array( $surface, [ 'core_login', 'core_registration', 'woo_login', 'woo_registration', 'woo_checkout', 'custom' ], true ) ? $surface : 'custom';
	}

    /**
     * Enqueue Google reCAPTCHA v3 scripts.
     *
     * @param string $site_key The reCAPTCHA v3 site key.
     * @return void
     */
	private function enqueue_recaptcha_scripts( string $site_key ): void {
		wp_enqueue_script(
			'sitefort-recaptcha',
			// phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Optional Google reCAPTCHA service integration requires Google's hosted client script.
			'https://www.google.com/recaptcha/api.js?render=' . rawurlencode( $site_key ),
			[ 'sitefort-captcha-runtime' ],
			SITEFORT_VERSION,
			true
		);
	}

	private function enqueue_recaptcha_v2_scripts(): void {
		wp_enqueue_script(
			'sitefort-recaptcha-v2',
			// phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Optional Google reCAPTCHA service integration requires Google's hosted client script.
			'https://www.google.com/recaptcha/api.js?onload=sitefortRecaptchaExplicitOnload&render=explicit',
			[ 'sitefort-captcha-runtime' ],
			SITEFORT_VERSION,
			true
		);
    }

	private function enqueue_recaptcha_v2_invisible_scripts(): void {
		wp_enqueue_script(
			'sitefort-recaptcha-v2-invisible',
			// phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Optional Google reCAPTCHA service integration requires Google's hosted client script.
			'https://www.google.com/recaptcha/api.js?onload=sitefortRecaptchaV2InvisibleOnload&render=explicit',
			[ 'sitefort-captcha-runtime' ],
			SITEFORT_VERSION,
			true
		);
	}

	private function enqueue_turnstile_scripts(): void {
		wp_enqueue_script(
			'sitefort-turnstile',
			// phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Optional Cloudflare Turnstile service integration requires Cloudflare's hosted client script.
			'https://challenges.cloudflare.com/turnstile/v0/api.js?onload=sitefortTurnstileExplicitOnload&render=explicit',
			[ 'sitefort-captcha-runtime' ],
			SITEFORT_VERSION,
			true
		);
    }

    /**
     * Enqueue shared login-page styles for visible CAPTCHA providers.
     */
    private function enqueue_login_styles(): void {
        if ( wp_style_is( 'sitefort-login-captcha', 'enqueued' ) ) {
            return;
        }

		$path = SITEFORT_PLUGIN_DIR . 'assets/captcha.css';
		wp_enqueue_style( 'sitefort-login-captcha', SITEFORT_PLUGIN_URL . 'assets/captcha.css', [], file_exists( $path ) ? (string) filemtime( $path ) : SITEFORT_VERSION );
    }

}
