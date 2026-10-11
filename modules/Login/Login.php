<?php

declare(strict_types=1);

namespace SiteFort\Modules\Login;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\IpDetector;
use SiteFort\Includes\Module_Loader;
use SiteFort\Includes\RequestInput;

/** Custom login and registration route protection. */
class Login implements Module {

    /** Legacy parameter removed from generated and redirected URLs. */
    private const LEGACY_TOKEN_VAR = 'sitefort_login_token';

    /** Domain-separates the short-lived login handoff MAC. */
    private const ACCESS_COOKIE_MAC_PREFIX = 'sitefort-login-access.v2.';

    /** Domain-separates registration-only authorization from login access. */
    private const REGISTRATION_COOKIE_MAC_PREFIX = 'sitefort-registration-access.v2.';

    /** Domain-separates the known-admin MAC from any other use of the secret. */
    private const KNOWN_ADMIN_MAC_PREFIX = 'sitefort-known-admin.v1.';

    /** @var bool Guard flag to prevent infinite loops in URL filters. */
    private bool $disable_filters = false;

    /** @var array{raw: string, decoded: string, script: string} Normalized request path variants. */
    private array $path_variants = [];

    /** @var array|null Cached settings. */
    private ?array $settings_cache = null;

    public function __construct( string $plugin_name, string $version ) {}

    public function initialize( Module_Loader $loader ): void {
        // Early request interception - runs immediately after core/theme init work.
        $loader->add_action( 'init', $this, 'handle_request_interception', 11, 0 );

        // wp-login.php handoff validation - fires only when wp-login.php loads.
        $loader->add_action( 'login_init', $this, 'validate_login_access' );

        // Remove WordPress's built-in /login and /admin redirects.
        $loader->add_action( 'init', $this, 'remove_admin_redirect_locations' );

        // Known-admin browsers: marked on login, refreshed in wp-admin, so an
        // expired session lands on the login page instead of the block page.
        $loader->add_action( 'set_logged_in_cookie', $this, 'mark_known_admin_browser', 10, 4 );
        $loader->add_action( 'admin_init', $this, 'refresh_known_admin_cookie', 10, 0 );

        // URL rewriting - priority 100 so we run after other plugins generate URLs.
        $loader->add_filter( 'site_url', $this, 'filter_generated_url', 100, 4 );
        $loader->add_filter( 'network_site_url', $this, 'filter_generated_url', 100, 4 );
        $loader->add_filter( 'wp_redirect', $this, 'filter_redirect', 10, 1 );
        $loader->add_filter( 'admin_url', $this, 'filter_admin_url', 100, 2 );

        // Comment/email URL leakage prevention.
        $loader->add_filter( 'comment_form_defaults', $this, 'filter_comment_form_defaults', 20, 1 );
        $loader->add_filter( 'comment_reply_link', $this, 'filter_comment_reply_link', 20, 1 );
        $loader->add_filter( 'post_comments_link', $this, 'filter_post_comments_link', 20, 1 );
        $loader->add_filter( 'comment_moderation_text', $this, 'filter_comment_moderation_email', 10, 2 );

        // Prevent private-route leakage to third-party services via Referer.
        // WordPress core emits this header via wp_admin_headers() on login_init.
        $loader->add_filter( 'admin_referrer_policy', $this, 'filter_admin_referrer_policy', 999, 1 );
        $loader->add_action( 'login_init', $this, 'send_referrer_policy', 999, 0 );
    }

    // -------------------------------------------------------------------------
    // Hook callbacks - request interception
    // -------------------------------------------------------------------------

    /**
     * Intercept requests at init to handle custom slug, wp-admin
     * blocking, and wp-signup.php blocking.
     */
    public function handle_request_interception(): void {
        if ( ! $this->feature_active() ) {
            return;
        }

        $settings = $this->get_settings();

        $this->get_normalized_request_path();

        // Skip API/system requests that must never be intercepted.
        if ( $this->is_api_request() ) {
            return;
        }

        $custom_slug             = $settings['rename_login_url_slug'];
        $register_slug           = $this->normalize_register_slug_setting( (string) ( $settings['rename_login_url_register_slug'] ?? '' ) );
        $custom_register_enabled = ( $register_slug !== 'wp-signup.php' );

        if ( $this->matches_public_route_slug( $custom_slug, [ 'index.php', 'wp-login.php' ] ) ) {
            // Host canonicalization belongs to the site, CDN, or web server.
            // Do not consume an alias-host request before those later redirect
            // handlers can move the browser to the WordPress home host. A
            // host-only handoff cookie created here would be unavailable after
            // that redirect and the canonical wp-login.php request would fail.
            if ( ! $this->request_uses_canonical_home_host() ) {
                return;
            }

            $query_args = $this->get_safe_query_args();
            if ( ( $query_args['action'] ?? '' ) === 'register' ) {
                if ( ! $this->registration_is_enabled() || $custom_register_enabled ) {
                    $this->handle_blocked_redirect();
                    return;
                }

                // Registration is a public, action-scoped flow. Do not mint a
                // cookie that would also authorize the private login action.
                $this->redirect_to_core_registration( $query_args, false );
                return;
            }
            $this->do_login_handoff( $query_args );
            return;
        }

        $register_route_scripts = is_multisite()
            ? [ 'index.php', 'wp-signup.php', 'wp-login.php' ]
            : [ 'index.php', 'wp-login.php' ];

        if ( $custom_register_enabled && $this->matches_public_route_slug( $register_slug, $register_route_scripts ) ) {
            // Give the site's existing hostname canonicalization the same
            // opportunity for the public registration route.
            if ( ! $this->request_uses_canonical_home_host() ) {
                return;
            }

            if ( ! $this->registration_request_is_allowed() ) {
                // Registration disabled - block access rather than showing a broken form.
                $this->handle_blocked_redirect();
                return;
            }
            if ( is_multisite() ) {
                // Multisite uses wp-signup.php for registration.
                $this->redirect_to_core_signup();
            } else {
                $query_args           = $this->get_safe_query_args();
                $query_args['action'] = 'register';
                $this->redirect_to_core_registration( $query_args, true );
            }
            return;
        }

        // register slug is configured.
        if ( $this->is_wp_signup_request() ) {
            if ( ! $this->registration_request_is_allowed() ) {
                $this->handle_blocked_redirect();
                return;
            }
            if ( $custom_register_enabled && ! is_user_logged_in() && ! $this->is_registration_validated() ) {
                $this->handle_blocked_redirect();
                return;
            }
        }

        if ( $this->is_wp_register_request() ) {
            if ( ! $this->registration_request_is_allowed() || ( $custom_register_enabled && ! is_user_logged_in() && ! $this->is_registration_validated() ) ) {
                $this->handle_blocked_redirect();
                return;
            }
        }

        // WordPress activation keys are 20-character alphanumeric strings generated
        // by wp_generate_password(20, false, false). Requiring this format prevents
        // trivial bypasses like ?key=x from reaching wp-activate.php without a
        // valid SiteFort handoff.
        if ( $this->is_wp_activate_request() ) {
            $key = $this->get_request_value( 'key' );
            if ( '' !== $key && (bool) preg_match( '/^[a-zA-Z0-9]{20,}$/', $key ) ) {
                return; // Looks like a genuine activation link from email.
            }
            if ( ! is_user_logged_in() && ! $this->is_validated() ) {
                $this->handle_blocked_redirect();
                return;
            }
        }

        // Security policy: default admin endpoints must never disclose or
        // bootstrap access to the hidden login URL. Known-admin browsers are
        // the exception; they fall through to core auth_redirect().
        if ( $this->is_wp_admin_request() ) {
            // Allow database repair if explicitly enabled.
            if ( $this->path_matches( 'wp-admin/maint/repair.php' ) && defined( 'WP_ALLOW_REPAIR' ) ) {
                return;
            }
            if ( ! is_user_logged_in() && ! $this->is_validated() ) {
                if ( $this->is_known_admin_browser() ) {
                    return;
                }
                $this->handle_blocked_redirect();
                return;
            }
        }
    }

    /**
     * Validate access to wp-login.php. Fires on login_init (only when
     * wp-login.php is actually being loaded).
     */
    public function validate_login_access(): void {
        if ( ! $this->feature_active() ) {
            return;
        }

        $settings = $this->get_settings();

        if ( is_user_logged_in() ) {
            return;
        }

        // Allow passthrough actions that must work without a private handoff.
        // Intentionally minimal - logout, lostpassword, etc. are routed through
        // the private entry path by our URL filters.
        $action = $this->get_effective_login_action();

		// SiteFort challenge actions are private continuations, not public login
		// endpoints. Allow them only when both the opaque token and its separate
		// HttpOnly browser binding resolve to the expected current step.
		$challenge_steps = [
			'sitefort_captcha_email'  => 'captcha_email',
			'sitefort_2fa'             => 'two_factor',
			'sitefort_password_change' => 'password_change',
		];
        if ( isset( $challenge_steps[ $action ] ) ) {
			$token = self::read_input_text_scalar( INPUT_GET, 'token' );
			if ( '' === $token ) {
				$token = self::read_input_text_scalar( INPUT_POST, 'sitefort_2fa_token' );
			}
			if ( '' === $token ) {
				$token = self::read_input_text_scalar( INPUT_POST, 'sitefort_pw_token' );
			}
			if ( '' !== $token && \SiteFort\Modules\TwoFactor\LoginSessionStore::is_valid_challenge( $token, $challenge_steps[ $action ] ) ) {
				return;
			}
			$this->handle_blocked_redirect();
			return;
		}

		// Password reset links are already protected by a high-entropy, one-time
		// core key. Keep those links on the canonical processor so emails do not
		// reveal the private login route. Core remains the authority that reports
		// invalid or expired keys to the user.
		if ( in_array( $action, [ 'rp', 'resetpass' ], true ) ) {
			if ( $this->has_password_reset_handoff() ) {
				return;
			}
			$this->handle_blocked_redirect();
			return;
		}

        $register_slug           = $this->normalize_register_slug_setting( (string) ( $settings['rename_login_url_register_slug'] ?? '' ) );
        $custom_register_enabled = ( $register_slug !== 'wp-signup.php' );

        // Some hosts internally rewrite the public login slug to wp-login.php
        // before PHP executes. Allow that handoff only when we can recover the
        // original public route from trusted server variables.
        if ( $this->matches_public_route_slug( (string) $settings['rename_login_url_slug'], [ 'index.php', 'wp-login.php' ] ) ) {
            // At login_init the canonical processor is already executing, so a
            // noncanonical-host internal rewrite cannot be left to a later
            // canonical redirect. Never mint an alias-scoped cookie or expose
            // the processor in that case.
            if ( ! $this->request_uses_canonical_home_host() ) {
                $this->handle_blocked_redirect();
                return;
            }

            if ( 'register' === $action ) {
                if ( $custom_register_enabled || ! $this->registration_is_enabled() ) {
                    $this->handle_blocked_redirect();
                }
                return;
            }

            // Direct internal rewrites do not pass through init's redirect, so
            // establish the same signed handoff before rendering the form.
            $this->set_cookie();
            return;
        }

        $allowed_actions = [
            'postpass',            // Password-protected post form.
        ];

        // Jetpack compatibility - allow SSO and JSON API authorization actions
        // only when Jetpack is actually handling them.
        if ( 'jetpack_json_api_authorization' === $action && has_filter( 'login_form_jetpack_json_api_authorization' ) ) {
            return;
        }
        if ( 'jetpack-sso' === $action && has_filter( 'login_form_jetpack-sso' ) ) {
            // Jetpack SSO redirects from wordpress.com - allow if its handler is present,
            // but block if authentication fails via login_form action.
            add_action( 'login_form_jetpack-sso', [ $this, 'block_access_public' ] );
            return;
        }

        if ( 'register' === $action && ! $this->registration_is_enabled() ) {
            $this->handle_blocked_redirect();
            return;
        }

        // Public registration is scoped to the resolved core action. It does
        // not authorize login, password reset, or third-party login actions.
        if (
            $this->registration_is_enabled()
            && ( $register_slug === 'wp-signup.php' || $this->is_registration_validated() )
        ) {
            $allowed_actions[] = 'register';
        }

        // Core redirects successful public registration to this informational
        // screen. Only the exact registered state is public.
        if (
            'checkemail' === $action
            && 'registered' === self::read_input_text_scalar( INPUT_GET, 'checkemail' )
            && $this->registration_is_enabled()
            && ( $register_slug === 'wp-signup.php' || $this->is_registration_validated() )
        ) {
            $allowed_actions[] = 'checkemail';
        }

        /**
         * Filter the list of allowed wp-login.php actions when login URL is renamed.
         *
         * @param string[] $allowed_actions Action names that bypass login rename protection.
         */
        $allowed_actions = apply_filters( 'sitefort_login_rename_allowed_actions', $allowed_actions );

        if ( ! empty( $action ) && in_array( $action, $allowed_actions, true ) ) {
            return;
        }

        // Custom login_form actions are not public by default. They continue to
        // work through the renamed login URL because validated requests fall
        // through to the signed-cookie check below. Public passthrough requires
        // an explicit allowlist decision via the filter.
        if ( ! empty( $action ) && has_action( 'login_form_' . $action ) ) {
            /**
             * Filter whether to publicly allow a third-party login_form action
             * without a SiteFort login handoff.
             *
             * @param bool   $allow  Whether to allow the action. Default false.
             * @param string $action The login action name.
             */
            if ( apply_filters( 'sitefort_login_rename_auto_allow_action', false, $action ) ) {
                return;
            }
        }

        // Validate the short-lived signed handoff cookie.
        if ( $this->is_validated() ) {
            return;
        }

        // Known-admin browsers get routed into the handoff flow instead of
        // blocked, so a bookmarked wp-login.php keeps working for staff.
        if ( $this->is_known_admin_browser() ) {
            $this->do_login_handoff( $this->get_safe_query_args() );
            return;
        }

        $this->handle_blocked_redirect();
    }

    /**
     * Remove WordPress's built-in /login, /admin, /dashboard redirects
     * that would leak the real wp-login.php and wp-admin URLs.
     */
    public function remove_admin_redirect_locations(): void {
        if ( $this->feature_active() ) {
            remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
        }
    }

    // -------------------------------------------------------------------------
    // Hook callbacks - URL filtering
    // -------------------------------------------------------------------------

    /**
     * Filter generated site/network URLs to rewrite wp-login.php references.
     *
     * @param string      $url     The full URL.
     * @param string      $path    The path (e.g. 'wp-login.php').
     * @param string|null $scheme  URL scheme.
     * @param int|null    $blog_id Blog ID.
     * @return string
     */
    public function filter_generated_url( $url, $path, $scheme = null, $blog_id = null ) {
        if ( $this->disable_filters ) {
            return $url;
        }

        if ( ! $this->feature_active() ) {
            return $url;
        }

        $settings = $this->get_settings();

        $url_str = (string) $url;
        $has_login  = strpos( $url_str, 'wp-login.php' ) !== false;
        $has_signup = strpos( $url_str, 'wp-signup.php' ) !== false;

        if ( ! $has_login && ! $has_signup ) {
            return $url;
        }

        // Parse path to detect action.
        $clean_path = explode( '?', (string) $path )[0];

        $register_slug           = $this->normalize_register_slug_setting( (string) ( $settings['rename_login_url_register_slug'] ?? '' ) );
        $custom_register_enabled = ( $register_slug !== 'wp-signup.php' );

        // Login form submissions remain on the canonical processor. Access is
        // authorized by the signed HttpOnly handoff cookie, so POST bodies no
        // longer need a 307 redirect through the public slug.
        if ( 'login_post' === $scheme ) {
            return remove_query_arg( self::LEGACY_TOKEN_VAR, $url );
        }

        // wp-signup.php: public while registration is enabled, or rewritten
        // to the configured registration-only slug. Never append a secret.
        if ( 'wp-signup.php' === $clean_path ) {
            if ( $custom_register_enabled ) {
                return home_url( '/' . $register_slug );
            }
            return remove_query_arg( self::LEGACY_TOKEN_VAR, $url );
        }

        if ( 'wp-login.php' !== $clean_path ) {
            return $url;
        }

        // Extract action from URL query string.
        $parsed = wp_parse_url( $url );
        $query  = [];
        if ( ! empty( $parsed['query'] ) ) {
            parse_str( $parsed['query'], $query );
        }
        $action = $query['action'] ?? '';

        // WordPress's registration screen prints Log In and Lost Password
        // links. Point those at the site's intentional public customer-login
        // surface (WooCommerce My Account when present) rather than disclosing
        // the private administrative login slug in page source.
        if ( $this->is_public_registration_context() && ( empty( $action ) || in_array( $action, [ 'login', 'lostpassword', 'retrievepassword' ], true ) ) ) {
            return $this->get_public_customer_login_url();
        }

        $public_login_actions = [ '', 'login', 'lostpassword', 'retrievepassword' ];
        if ( in_array( (string) $action, $public_login_actions, true ) ) {
            // Once the browser has entered through the private route, core can
            // link directly to its processor without repeating the slug in
            // page source. On a public page, never turn wp_login_url() into a
            // discovery oracle; customers use the public account page instead.
            if ( $this->is_validated() ) {
                return remove_query_arg( self::LEGACY_TOKEN_VAR, $url );
            }
            if ( ! $this->is_known_admin_browser() ) {
                return $this->get_public_customer_login_url();
            }
        }

        // Postpass: password-protected posts - pass through unmodified.
        if ( 'postpass' === $action ) {
            return $url;
        }

		// Core password-reset keys already authorize only the reset operation.
		// Do not embed the private login slug in reset emails or page source.
		if ( in_array( (string) $action, [ 'rp', 'resetpass' ], true ) ) {
			return remove_query_arg( self::LEGACY_TOKEN_VAR, $url );
		}

        // Registration: use custom register slug when configured.
        if ( 'register' === $action && $custom_register_enabled ) {
            if ( ! $this->registration_is_enabled() ) {
                return $this->get_public_customer_login_url();
            }
            unset( $query['action'] );
            $register_url = home_url( '/' . $register_slug );
            if ( ! empty( $query ) ) {
                $register_url = add_query_arg( $query, $register_url );
            }
            return $register_url;
        }
        if ( 'register' === $action ) {
            return $this->registration_is_enabled()
                ? remove_query_arg( self::LEGACY_TOKEN_VAR, $url )
                : $this->get_public_customer_login_url();
        }

        if ( isset( $query['checkemail'] ) && 'registered' === (string) $query['checkemail'] && $this->registration_is_enabled() ) {
            return remove_query_arg( self::LEGACY_TOKEN_VAR, $url );
        }

        // Known-admin plain login URL: route through the private handoff.
        if ( empty( $action ) || 'login' === $action ) {
            unset( $query['action'] );
            $custom_url = home_url( '/' . $settings['rename_login_url_slug'] );
            if ( ! empty( $query ) ) {
                $custom_url = add_query_arg( $query, $custom_url );
            }
            return $custom_url;
        }

        // All other actions (rp, resetpass, plugin actions, etc.) route through
        // the private entry point so a receiving browser gets its own handoff.
        unset( $query[ self::LEGACY_TOKEN_VAR ] );
        $custom_url = home_url( '/' . $settings['rename_login_url_slug'] );
        if ( ! empty( $query ) ) {
            $custom_url = add_query_arg( $query, $custom_url );
        }
        return $custom_url;
    }

    /**
     * Filter login-page redirects through the appropriate private or public route.
     *
     * @param string $location Redirect URL.
     * @return string
     */
    public function filter_redirect( $location ) {
        if ( $this->disable_filters ) {
            return $location;
        }

        if ( ! $this->feature_active() ) {
            return $location;
        }

        $settings = $this->get_settings();

        $loc = (string) $location;
        if ( ! $this->is_internal_url_target( $loc ) ) {
            return $location;
        }

        if ( $this->is_login_endpoint_url( $loc ) ) {
            $parsed = wp_parse_url( $loc );
            if ( ! is_array( $parsed ) ) {
                return $location;
            }

            $path = isset( $parsed['path'] ) ? trim( (string) $parsed['path'], '/' ) : '';
            if ( '' === $path ) {
                return $location;
            }

            $base = basename( trim( urldecode( $path ), '/' ) );
            if ( 'wp-login.php' !== $base ) {
                // Keep wp-signup.php behavior unchanged.
                return $location;
            }

            $query = [];
            if ( ! empty( $parsed['query'] ) ) {
                parse_str( (string) $parsed['query'], $query );
            }

            // Postpass must remain on wp-login.php.
            if ( ( $query['action'] ?? '' ) === 'postpass' ) {
                return $location;
            }
			$challenge_steps = [
				'sitefort_captcha_email'  => 'captcha_email',
				'sitefort_2fa'             => 'two_factor',
				'sitefort_password_change' => 'password_change',
			];
			$challenge_action = (string) ( $query['action'] ?? '' );
			$challenge_token  = isset( $query['token'] ) && is_scalar( $query['token'] ) ? sanitize_text_field( (string) $query['token'] ) : '';
			if ( isset( $challenge_steps[ $challenge_action ] )
				&& '' !== $challenge_token
				&& \SiteFort\Modules\TwoFactor\LoginSessionStore::is_valid_challenge( $challenge_token, $challenge_steps[ $challenge_action ] ) ) {
				return remove_query_arg( self::LEGACY_TOKEN_VAR, $location );
			}
			if ( in_array( (string) ( $query['action'] ?? '' ), [ 'rp', 'resetpass' ], true ) ) {
				return remove_query_arg( self::LEGACY_TOKEN_VAR, $location );
			}

            $redirect_action = (string) ( $query['action'] ?? '' );
            if (
                ! isset( $query['checkemail'] )
                && in_array( $redirect_action, [ '', 'login', 'lostpassword', 'retrievepassword' ], true )
            ) {
                if ( $this->is_validated() ) {
                    return remove_query_arg( self::LEGACY_TOKEN_VAR, $location );
                }
                if ( ! $this->is_known_admin_browser() ) {
                    return $this->get_public_customer_login_url();
                }
            }

            if ( isset( $query['checkemail'] ) && 'registered' === (string) $query['checkemail'] && $this->registration_is_enabled() ) {
                return remove_query_arg( self::LEGACY_TOKEN_VAR, $location );
            }

            $register_slug           = $this->normalize_register_slug_setting( (string) ( $settings['rename_login_url_register_slug'] ?? '' ) );
            $custom_register_enabled = ( $register_slug !== 'wp-signup.php' );
            if ( ( $query['action'] ?? '' ) === 'register' && $custom_register_enabled ) {
                if ( ! $this->registration_is_enabled() ) {
                    return $this->get_public_customer_login_url();
                }
                unset( $query['action'], $query[ self::LEGACY_TOKEN_VAR ] );
                $register_url = home_url( '/' . $register_slug );
                if ( ! empty( $query ) ) {
                    $register_url = add_query_arg( $query, $register_url );
                }
                return $register_url;
            }
            if ( ( $query['action'] ?? '' ) === 'register' ) {
                return $this->registration_is_enabled()
                    ? remove_query_arg( self::LEGACY_TOKEN_VAR, $location )
                    : $this->get_public_customer_login_url();
            }

            if ( $this->is_public_registration_context() ) {
                return $this->get_public_customer_login_url();
            }

            unset( $query[ self::LEGACY_TOKEN_VAR ] );
            $custom_url = home_url( '/' . $settings['rename_login_url_slug'] );
            if ( ! empty( $query ) ) {
                $custom_url = add_query_arg( $query, $custom_url );
            }
            return $custom_url;
        }

        return $location;
    }

    /**
     * Filter admin_url for paths that redirect unauthenticated users to
     * wp-login.php (for example, email verification links).
     *
     * @param string $url  Admin URL.
     * @param string $path Path appended.
     * @return string
     */
    public function filter_admin_url( $url, $path ) {
        if ( $this->disable_filters ) {
            return $url;
        }

        if ( ! $this->feature_active() ) {
            return $url;
        }

        $settings = $this->get_settings();

        // Email verification and similar paths that require login.
        // Route through the private slug, not a public wp-admin URL.
        if ( strpos( (string) $path, 'profile.php?newuseremail=' ) === 0
             || strpos( (string) $path, 'admin.php?action=confirm_admin_email' ) === 0 ) {
            $login_url = home_url( '/' . (string) $settings['rename_login_url_slug'] );
            return add_query_arg( 'redirect_to', (string) $url, $login_url );
        }

        return $url;
    }

    // -------------------------------------------------------------------------
    // Hook callbacks - comment/email leak prevention
    // -------------------------------------------------------------------------

    /**
     * Replace the "must be logged in" comment form link so it doesn't
     * expose wp-login.php when login URL hiding is active.
     *
     * @param array $defaults Comment form defaults.
     * @return array
     */
    public function filter_comment_form_defaults( $defaults ) {
        if ( ! $this->feature_active() || is_user_logged_in() ) {
            return $defaults;
        }

        // A comment form is public content. Never render the private admin
        // login slug into its HTML; use the intentional customer-login surface.
        $login_url = $this->get_public_customer_login_url();
        $defaults['must_log_in'] = sprintf(
            '<p class="must-log-in">%s</p>',
            sprintf(
                /* translators: %s: login URL */
                __( 'You must be <a href="%s">logged in</a> to post a comment.', 'sitefort' ),
                esc_url( add_query_arg( 'redirect_to', (string) ( get_permalink() ?? '' ), $login_url ) )
            )
        );

        return $defaults;
    }

    /**
     * Hide the comment reply link when login URL hiding is active and
     * comment registration is required but the user is logged out.
     * Prevents the link from exposing wp-login.php.
     *
     * @param string $html Reply link HTML.
     * @return string
     */
    public function filter_comment_reply_link( $html ) {
        if ( ! $this->feature_active() ) {
            return $html;
        }

        if ( get_option( 'comment_registration' ) && ! is_user_logged_in() ) {
            return '';
        }

        return $html;
    }

    /**
     * Hide the post comments link when login URL hiding is active and
     * comment registration is required but the user is logged out.
     *
     * @param string $html Post comments link HTML.
     * @return string
     */
    public function filter_post_comments_link( $html ) {
        if ( ! $this->feature_active() ) {
            return $html;
        }

        if ( get_option( 'comment_registration' ) && ! is_user_logged_in() ) {
            return '';
        }

        return $html;
    }

    /**
     * Rewrite administrative URLs in comment moderation emails through the
     * configured private entry route without embedding an access secret.
     *
     * @param string $text       Email body.
     * @param int    $comment_id Comment ID.
     * @return string
     */
    public function filter_comment_moderation_email( $text, $comment_id ) {
        if ( ! $this->feature_active() ) {
            return $text;
        }

        $settings = $this->get_settings();

        // Moderation mail is an administrative channel; preserve its destination
        // as redirect_to while routing authentication through the private slug.
        $text = preg_replace_callback(
            '#(https?://[^\s]*(?:wp-login\.php|wp-admin)[^\s]*)#',
            function ( $matches ) use ( $settings ) {
                $full = $matches[1];
                $url  = rtrim( $full, '.,;:)>' );
                $tail = substr( $full, strlen( $url ) );
                if ( ! $this->is_internal_url_target( $url ) ) {
                    return $full;
                }
                $login_url = home_url( '/' . (string) $settings['rename_login_url_slug'] );
                return add_query_arg( 'redirect_to', $url, $login_url ) . $tail;
            },
            $text
        );

        return $text;
    }

    /**
     * Send Referrer-Policy on login pages to keep private-route and reset-key
     * data out of requests to external services.
     */
    public function send_referrer_policy(): void {
        if ( $this->feature_active() && ! headers_sent() ) {
            header( 'Referrer-Policy: no-referrer' );
        }
    }

    /**
     * Force no-referrer on login/signup requests.
     *
     * This filter is consumed by WordPress core's wp_admin_headers() on login_init.
     */
    public function filter_admin_referrer_policy( string $policy ): string {
        if ( ! $this->feature_active() ) {
            return $policy;
        }

        if ( empty( $this->path_variants ) ) {
            $this->get_normalized_request_path();
        }

        foreach ( $this->path_variants as $variant ) {
            if ( $variant === 'wp-login.php' || $variant === 'wp-signup.php' ) {
                return 'no-referrer';
            }
        }

        return $policy;
    }

    /**
     * Public wrapper for block_access used as a hook callback (Jetpack SSO).
     */
    public function block_access_public(): void {
        if ( ! is_user_logged_in() && ! $this->is_validated() ) {
            $this->handle_blocked_redirect();
        }
    }

    // -------------------------------------------------------------------------
    // Signed handoff cookie management
    // -------------------------------------------------------------------------

    /**
     * Check whether the request carries a valid short-lived, signed handoff
     * cookie. Query and form tokens are deliberately not accepted.
     */
    private function is_validated(): bool {
        return $this->is_signed_handoff_cookie_valid(
            $this->get_access_cookie_name(),
            self::ACCESS_COOKIE_MAC_PREFIX
        );
    }

    private function is_registration_validated(): bool {
        return $this->is_signed_handoff_cookie_valid(
            $this->get_registration_cookie_name(),
            self::REGISTRATION_COOKIE_MAC_PREFIX
        );
    }

    private function is_signed_handoff_cookie_valid( string $cookie_name, string $mac_prefix ): bool {
        $raw         = self::read_cookie_text_scalar( $cookie_name );
        if ( $raw === '' || 3 !== substr_count( $raw, '.' ) ) {
            return false;
        }

        [ $version, $expires, $nonce, $mac ] = explode( '.', $raw, 4 );
        if (
            $version !== 'v2'
            || ! ctype_digit( $expires )
            || ! preg_match( '/^[a-f0-9]{32}$/', $nonce )
            || ! preg_match( '/^[a-f0-9]{64}$/', $mac )
        ) {
            return false;
        }

        $expires_int = (int) $expires;
        if ( $expires_int <= time() ) {
            return false;
        }

        // Reject arbitrarily far-future cookies even if a former secret was
        // exposed; legitimate cookies are never issued beyond one day.
        if ( $expires_int > time() + DAY_IN_SECONDS + MINUTE_IN_SECONDS ) {
            return false;
        }

        $payload  = $mac_prefix . $cookie_name . '.' . $expires . '.' . $nonce;
        $expected = hash_hmac( 'sha256', $payload, $this->get_access_secret() );

        return hash_equals( $expected, $mac );
    }

    /**
     * Set the authorization cookie with SameSite=Lax (PHP 7.3+).
     * Uses both WordPress cookie paths and a host-only scope.
     */
    private function set_cookie(): void {
        $this->set_signed_handoff_cookie(
            $this->get_access_cookie_name(),
            self::ACCESS_COOKIE_MAC_PREFIX
        );
    }

    private function set_registration_cookie(): void {
        $this->set_signed_handoff_cookie(
            $this->get_registration_cookie_name(),
            self::REGISTRATION_COOKIE_MAC_PREFIX
        );
    }

    private function set_signed_handoff_cookie( string $cookie_name, string $mac_prefix ): void {

        if ( headers_sent() ) {
            return;
        }

        $ttl         = (int) apply_filters( 'sitefort_login_rename_access_cookie_ttl', HOUR_IN_SECONDS );
        $ttl         = max( 5 * MINUTE_IN_SECONDS, min( DAY_IN_SECONDS, $ttl ) );
        $expires     = time() + $ttl;
        $nonce       = bin2hex( random_bytes( 16 ) );
        $payload     = $mac_prefix . $cookie_name . '.' . $expires . '.' . $nonce;
        $mac         = hash_hmac( 'sha256', $payload, $this->get_access_secret() );
        $value       = 'v2.' . $expires . '.' . $nonce . '.' . $mac;

        // Handoff cookies are host-only. This prevents sibling subdomains from
        // injecting/overwriting them; configuration validation requires the
        // public entry and canonical processor to share a hostname.
        $paths = [ COOKIEPATH ?: '/' ];
        if ( defined( 'SITECOOKIEPATH' ) && SITECOOKIEPATH && SITECOOKIEPATH !== COOKIEPATH ) {
            $paths[] = SITECOOKIEPATH;
        }

        foreach ( array_values( array_unique( $paths ) ) as $path ) {
            setcookie( $cookie_name, $value, [
                'expires'  => $expires,
                'path'     => $path,
                'domain'   => '',
                'secure'   => is_ssl(),
                'httponly' => true,
                'samesite' => 'Lax',
            ] );
        }
    }

    private function get_access_cookie_name(): string {
        $blog_id = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1;
        return 'sitefort_login_auth_' . COOKIEHASH . '_' . max( 1, $blog_id );
    }

    private function get_registration_cookie_name(): string {
        $blog_id = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1;
        return 'sitefort_registration_auth_' . COOKIEHASH . '_' . max( 1, $blog_id );
    }

    /**
     * Get the HMAC signing secret, generating one on first use.
     */
    private function get_access_secret(): string {
        $token_data = \SiteFort\Includes\SettingsStore::get_field( \SiteFort\Includes\SettingsStore::COL_STATE, 'login_access_token', [] );
        if ( ! is_array( $token_data ) ) { $token_data = []; }

        if ( ! empty( $token_data['token'] ) && is_string( $token_data['token'] ) ) {
            $stored = $token_data['token'];
            if ( (bool) preg_match( '/^[a-f0-9]{64}$/', $stored ) ) {
                return $stored;
            }
        }

        return self::regenerate_access_token();
    }

    /**
     * Regenerate the login handoff signing secret.
     *
     * Static so it can be called from other modules (e.g. Hardening on slug change)
     * without instantiating a Login object.
     *
     * @return string The new signing secret.
     */
    public static function regenerate_access_token(): string {
        // Use a CSPRNG (/dev/urandom on Linux/macOS, CryptGenRandom on Windows)
        // rather than wp_generate_password() which on WordPress < 6.0 fell back
        // to the seeded wp_rand() and is NOT cryptographically secure.
        $token = bin2hex( random_bytes( 32 ) ); // 256-bit entropy
        \SiteFort\Includes\SettingsStore::set_field( \SiteFort\Includes\SettingsStore::COL_STATE, 'login_access_token', [
            'token'        => $token,
            'generated_at' => time(),
        ] );
        return $token;
    }

    // -------------------------------------------------------------------------
    // Known-admin browser cookie
    // -------------------------------------------------------------------------

    /**
     * Mark the browser as known when WordPress issues a session cookie.
     *
     * Hooked to set_logged_in_cookie, not wp_login: it carries the Remember
     * Me signal via $expire and also fires for SSO plugins that call
     * wp_set_auth_cookie() directly.
     *
     * @param string $logged_in_cookie Cookie value (unused).
     * @param int    $expire           Browser cookie expiry; 0 when Remember Me was unchecked.
     * @param int    $expiration       Session expiration (unused).
     * @param int    $user_id          User the session belongs to.
     */
    public function mark_known_admin_browser( $logged_in_cookie = '', $expire = 0, $expiration = 0, $user_id = 0 ): void {
        unset( $logged_in_cookie, $expiration );

        if ( headers_sent() || ! $this->known_admin_feature_active() ) {
            return;
        }

        $user = is_numeric( $user_id ) ? get_userdata( (int) $user_id ) : false;
        if ( ! ( $user instanceof \WP_User ) || ! $this->user_is_known_admin_candidate( $user ) ) {
            return;
        }

        $this->set_known_admin_cookie( ! empty( $expire ) );
    }

    /**
     * Keep the known-admin cookie fresh while a wp-admin user is working.
     * Re-issues at most once a day to avoid a Set-Cookie header on every
     * admin request.
     */
    public function refresh_known_admin_cookie(): void {
        if ( wp_doing_ajax() || headers_sent() ) {
            return;
        }

        if ( ! $this->known_admin_feature_active() || ! is_user_logged_in() ) {
            return;
        }

        if ( ! $this->user_is_known_admin_candidate( wp_get_current_user() ) ) {
            return;
        }

        $state = $this->parse_known_admin_cookie();
        if ( $state ) {
            $remembered = $state['remembered'];
            if ( $state['expires'] > time() + $this->get_known_admin_ttl( $remembered ) - DAY_IN_SECONDS ) {
                return; // Issued within the last day.
            }
        } else {
            // Session predates the cookie (e.g. feature just enabled).
            $remembered = $this->current_session_is_remembered();
        }

        $this->set_known_admin_cookie( $remembered );
    }

    /**
     * Whether this browser previously held a wp-admin session.
     *
     * Intentionally survives logout; all it grants is a route to the login
     * page instead of the block page. Rotating the secret revokes every
     * device at once.
     */
    private function is_known_admin_browser(): bool {
        if ( ! $this->known_admin_feature_active() ) {
            return false;
        }

        return null !== $this->parse_known_admin_cookie();
    }

    /**
     * Parse and verify the known-admin cookie.
     *
     * Format: v1.<expires>.<r|s>.<hmac>. The r/s tier records whether the
     * login used Remember Me so refreshes keep the same lifetime.
     *
     * @return array{expires: int, remembered: bool}|null Null when missing, invalid, or expired.
     */
    private function parse_known_admin_cookie(): ?array {
        $raw = self::read_cookie_text_scalar( 'sitefort_known_admin_' . COOKIEHASH );
        if ( '' === $raw || 3 !== substr_count( $raw, '.' ) ) {
            return null;
        }

        list( $version, $expires, $tier, $mac ) = explode( '.', $raw, 4 );
        if ( 'v1' !== $version || '' === $mac || ! ctype_digit( $expires ) || ! in_array( $tier, [ 'r', 's' ], true ) ) {
            return null;
        }

        $expected = hash_hmac( 'sha256', self::KNOWN_ADMIN_MAC_PREFIX . $expires . '.' . $tier, $this->get_known_admin_secret() );
        if ( ! hash_equals( $expected, $mac ) ) {
            return null;
        }

        if ( (int) $expires <= time() ) {
            return null;
        }

        return [
            'expires'    => (int) $expires,
            'remembered' => ( 'r' === $tier ),
        ];
    }

    private function set_known_admin_cookie( bool $remembered ): void {
        $expires = time() + $this->get_known_admin_ttl( $remembered );
        $tier    = $remembered ? 'r' : 's';
        $mac     = hash_hmac( 'sha256', self::KNOWN_ADMIN_MAC_PREFIX . $expires . '.' . $tier, $this->get_known_admin_secret() );
        $value   = 'v1.' . $expires . '.' . $tier . '.' . $mac;

        $cookie_domain = (string) COOKIE_DOMAIN;
        if ( is_multisite() && defined( 'SUBDOMAIN_INSTALL' ) && SUBDOMAIN_INSTALL ) {
            $network = get_network();
            if ( $network ) {
                $cookie_domain = '.' . ltrim( $network->domain, '.' );
            }
        }

        // wp-admin lives under the site path, which can diverge from the home
        // path (WordPress in its own directory). Set on both, like core does.
        $paths = [ COOKIEPATH ?: '/' ];
        if ( defined( 'SITECOOKIEPATH' ) && SITECOOKIEPATH && SITECOOKIEPATH !== COOKIEPATH ) {
            $paths[] = SITECOOKIEPATH;
        }

        foreach ( $paths as $path ) {
            setcookie( 'sitefort_known_admin_' . COOKIEHASH, $value, [
                'expires'  => $expires,
                'path'     => $path,
                'domain'   => $cookie_domain,
                'secure'   => is_ssl(),
                'httponly' => true,
                'samesite' => 'Lax',
            ] );
        }
    }

    /**
     * Remember Me detection for sessions that predate the known-admin cookie:
     * a logged_in cookie with over three days left can only come from a
     * Remember Me login (14-day vs 2-day lifetime).
     */
    private function current_session_is_remembered(): bool {
        $parsed = wp_parse_auth_cookie( '', 'logged_in' );
        if ( ! is_array( $parsed ) || empty( $parsed['expiration'] ) || ! is_numeric( $parsed['expiration'] ) ) {
            return false;
        }

        return (int) $parsed['expiration'] > time() + 3 * DAY_IN_SECONDS;
    }

    private function known_admin_feature_active(): bool {
        if ( ! $this->feature_active() ) {
            return false;
        }

        /**
         * Filter whether known-admin browsers bypass login rename blocking.
         *
         * @param bool $enabled Default true.
         */
        return (bool) apply_filters( 'sitefort_login_rename_known_admin_enabled', true );
    }

    private function user_is_known_admin_candidate( \WP_User $user ): bool {
        /**
         * Filter the capability that marks a browser as a known wp-admin user.
         *
         * @param string $cap Capability name. Default 'edit_posts'.
         */
        $cap = (string) apply_filters( 'sitefort_login_rename_known_admin_cap', 'edit_posts' );

        return $user->exists() && user_can( $user, $cap );
    }

    private function get_known_admin_ttl( bool $remembered ): int {
        $default = $remembered ? 30 * DAY_IN_SECONDS : 7 * DAY_IN_SECONDS;

        /**
         * Filter how long a browser stays known after an admin login.
         *
         * @param int  $ttl        Lifetime in seconds. Default 30 days with
         *                         Remember Me, 7 days without.
         * @param bool $remembered Whether the login used Remember Me.
         */
        $ttl = (int) apply_filters( 'sitefort_login_rename_known_admin_ttl', $default, $remembered );

        return max( HOUR_IN_SECONDS, $ttl );
    }

    private function get_known_admin_secret(): string {
        $data = \SiteFort\Includes\SettingsStore::get_field( \SiteFort\Includes\SettingsStore::COL_STATE, 'known_admin_secret', [] );
        if ( is_array( $data ) && ! empty( $data['secret'] ) && is_string( $data['secret'] ) && (bool) preg_match( '/^[a-f0-9]{64}$/', $data['secret'] ) ) {
            return $data['secret'];
        }

        return self::regenerate_known_admin_secret();
    }

    /**
     * Rotate the known-admin secret, revoking every known-admin cookie.
     *
     * Static so other modules ("log out everywhere", password resets) can
     * revoke devices without a Login instance.
     *
     * @return string The new secret.
     */
    public static function regenerate_known_admin_secret(): string {
        $secret = bin2hex( random_bytes( 32 ) );
        \SiteFort\Includes\SettingsStore::set_field( \SiteFort\Includes\SettingsStore::COL_STATE, 'known_admin_secret', [
            'secret'       => $secret,
            'generated_at' => time(),
        ] );
        return $secret;
    }

    // -------------------------------------------------------------------------
    // Request handling helpers
    // -------------------------------------------------------------------------

    /**
     * Establish a short-lived browser handoff and redirect to wp-login.php.
     * No credential or reusable secret is placed in the URL.
     *
     * @param array $query_args Extra query args to forward.
     */
    private function do_login_handoff( array $query_args = [] ): void {
        $this->set_cookie();

        // Disable URL filters to prevent infinite redirect loop.
        // Flag stays true through wp_redirect() since exit follows immediately.
        $this->disable_filters = true;

        unset( $query_args[ self::LEGACY_TOKEN_VAR ] );
        $url = add_query_arg( $query_args, site_url( 'wp-login.php' ) );

        nocache_headers();
        $status = $this->get_redirect_status();
        wp_redirect( $url, $status ); // phpcs:ignore
        exit;
    }

    /**
     * Redirect to the public multisite registration processor without
     * authorizing any login action.
     */
    private function redirect_to_core_signup(): void {
        $this->set_registration_cookie();
        $this->disable_filters = true;
        $url = network_site_url( 'wp-signup.php' );
        nocache_headers();
        $status = $this->get_redirect_status();
        wp_redirect( $url, $status ); // phpcs:ignore
        exit;
    }

    /**
     * Redirect to WordPress's public, registration-only action. This flow is
     * deliberately not upgraded into private login access.
     *
     * @param array<string,mixed> $query_args
     * @param bool                $authorize_registration Whether the request
     *                                                    came through the
     *                                                    custom register slug.
     */
    private function redirect_to_core_registration( array $query_args = [], bool $authorize_registration = false ): void {
        if ( $authorize_registration ) {
            $this->set_registration_cookie();
        }
        $this->disable_filters = true;
        unset( $query_args[ self::LEGACY_TOKEN_VAR ] );
        $query_args['action'] = 'register';
        $url = add_query_arg( $query_args, site_url( 'wp-login.php' ) );
        nocache_headers();
        $status = $this->get_redirect_status();
        wp_redirect( $url, $status ); // phpcs:ignore
        exit;
    }

    /**
     * Return the appropriate HTTP redirect status code.
     * 307 for POST (preserves method + body), 302 for everything else. Login
     * forms post directly to core, so 307 is retained only for third-party
     * clients that POST to the public entry route itself.
     */
    private function get_redirect_status(): int {
        $request_method = strtoupper( self::read_server_route_scalar( 'REQUEST_METHOD' ) );
        return ( 'POST' === $request_method ) ? 307 : 302;
    }

    /**
     * Handle a blocked access attempt using the configured behavior.
     * Modes:
     * - 403: deny access with the SiteFort restricted page.
     * - 404: return not found.
     * - redirect: send visitor to configured local URL/path (defaults to `/`).
     */
    private function handle_blocked_redirect(): void {
        $settings = $this->get_settings();
        $behavior = $this->normalize_block_behavior_setting( (string) ( $settings['rename_login_url_block_behavior'] ?? '' ) );

        if ( $behavior === 'redirect' ) {
            $redirect_url = $this->normalize_redirect_url_setting( (string) ( $settings['rename_login_url_redirect_url'] ?? '' ) );
            if ( $redirect_url === '' ) {
                $redirect_url = '/';
            }
            if ( $redirect_url !== '' ) {
                $target = home_url( $redirect_url );
                $slug   = $this->extract_first_slug( (string) wp_parse_url( $target, PHP_URL_PATH ) );

                $protected_slugs = [
                    sanitize_title( (string) ( $settings['rename_login_url_slug'] ?? '' ) ),
                    sanitize_title( $this->normalize_register_slug_setting( (string) ( $settings['rename_login_url_register_slug'] ?? '' ) ) ),
                    sanitize_title( 'wp-login.php' ),
                    sanitize_title( 'wp-signup.php' ),
                    sanitize_title( 'wp-register.php' ),
                    sanitize_title( 'wp-activate.php' ),
                    sanitize_title( 'wp-admin' ),
                    sanitize_title( 'xmlrpc.php' ),
                    sanitize_title( 'wp-cron.php' ),
                ];

                $rest_prefix = function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json';
                if ( is_string( $rest_prefix ) && $rest_prefix !== '' ) {
                    $protected_slugs[] = sanitize_title( $rest_prefix );
                }
                $protected_slugs = array_values( array_unique( array_filter( $protected_slugs ) ) );

                if ( $slug === '' || ! in_array( $slug, $protected_slugs, true ) ) {
                    wp_safe_redirect( $target, 302 );
                    exit;
                }
            }
        } elseif ( $behavior === '404' ) {
            $this->block_access_not_found();
            return;
        }

        $this->block_access();
    }

    private function normalize_block_behavior_setting( string $value ): string {
        $mode = strtolower( trim( $value ) );
        if ( in_array( $mode, [ '403', '404', 'redirect' ], true ) ) {
            return $mode;
        }

        return '404';
    }

    private function normalize_redirect_url_setting( string $value ): string {
        $raw = trim( $value );
        if ( $raw === '' ) {
            return '';
        }

        if ( preg_match( '/^[a-z][a-z0-9+\-.]*:\/\//i', $raw ) ) {
            $safe_url = esc_url_raw( $raw );
            if ( $safe_url === '' ) {
                return '';
            }
            $home_host   = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
            $target_host = wp_parse_url( $safe_url, PHP_URL_HOST );
            if ( ! is_string( $home_host ) || ! is_string( $target_host ) || strtolower( $home_host ) !== strtolower( $target_host ) ) {
                return '';
            }
            $path  = (string) wp_parse_url( $safe_url, PHP_URL_PATH );
            $query = (string) wp_parse_url( $safe_url, PHP_URL_QUERY );
            $path  = '/' . ltrim( $path, '/' );
            if ( $path === '' ) {
                $path = '/';
            }
            return $query !== '' ? $path . '?' . $query : $path;
        }

        if ( 0 === strpos( $raw, '/' ) ) {
            $path  = (string) wp_parse_url( $raw, PHP_URL_PATH );
            $query = (string) wp_parse_url( $raw, PHP_URL_QUERY );
            $path  = '/' . ltrim( $path, '/' );
            if ( $path === '' ) {
                $path = '/';
            }
            return $query !== '' ? $path . '?' . $query : $path;
        }

        $slug = sanitize_title( $raw );
        if ( $slug === '' ) {
            return '';
        }

        return '/' . $slug;
    }

    private function extract_first_slug( string $path ): string {
        $trimmed = trim( $path, '/' );
        if ( $trimmed === '' ) {
            return '';
        }

        $parts = explode( '/', $trimmed );
        return sanitize_title( (string) ( $parts[0] ?? '' ) );
    }

    /**
     * Hard-block with a 404 Not Found response.
     *
     * Renders the self-contained block page, not the theme's 404 template:
     * this fires on `init`, before themes and front-end plugins (e.g.
     * WooCommerce) finish booting, so a theme template would fatal here.
     */
    private function block_access_not_found(): void {
        global $wp_query, $wp_the_query;

        if ( ! ( $wp_query instanceof \WP_Query ) ) {
            $wp_query = new \WP_Query();
        }

        $wp_query->set_404();
        $wp_query->query_vars['error'] = '404';
        $wp_the_query = $wp_query;

        status_header( 404 );
        nocache_headers();

        $this->render_block_page(
            404,
            __( 'The requested resource could not be found on this server.', 'sitefort' ),
            __( 'Not Found', 'sitefort' )
        );
    }

    /**
     * Hard-block with a 403 Forbidden error.
     */
    private function block_access(): void {
        $this->render_block_page(
            403,
            __( 'This login page is protected by this site\'s SiteFort access controls.', 'sitefort' ),
            __( 'Forbidden', 'sitefort' )
        );
    }

    private function render_block_page( int $code, string $message, string $die_title ): void {
        if ( ! function_exists( 'sitefort_render_block_page' ) ) {
            $block_page = dirname( __DIR__ ) . '/Firewall/block-page.php';
            if ( is_readable( $block_page ) ) {
                require_once $block_page;
            }
        }

        if ( function_exists( 'sitefort_render_block_page' ) ) {
            sitefort_render_block_page( $code, $message, IpDetector::get_ip() );
            exit;
        }

        wp_die( esc_html( $message ), esc_html( $die_title ), absint( $code ) );
    }

    /**
     * Check if the current request is an API/system request that must
     * bypass login URL protection entirely.
     */
    private function is_api_request(): bool {
        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return true;
        }
        if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
            return true;
        }
        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            return true;
        }
        if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
            return true;
        }
        if ( defined( 'WP_CLI' ) && WP_CLI ) {
            return true;
        }

        // Some request-type constants are not reliable across all server handoffs.
        // Fall back to normalized path matching for rewrite compatibility.
        if ( empty( $this->path_variants ) ) {
            $this->get_normalized_request_path();
        }

        // Use WordPress's own REST prefix (defaults to 'wp-json' but can be filtered).
        $rest_prefix = function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json';
        $rest_prefix = is_string( $rest_prefix ) ? trim( $rest_prefix, '/' ) : 'wp-json';
        $api_paths   = [
            'wp-admin/admin-ajax.php',
            'wp-admin/admin-post.php',
            'xmlrpc.php',
            'wp-cron.php',
        ];

        foreach ( $this->path_variants as $variant ) {
            foreach ( $api_paths as $path ) {
                if ( $variant === $path ) {
                    return true;
                }
            }

            if ( $rest_prefix !== '' && ( $variant === $rest_prefix || strpos( $variant, $rest_prefix . '/' ) === 0 ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Single source of truth for whether rename-login enforcement and URL
     * rewriting are safe to run. Every hook must fail open together during an
     * emergency bypass, incomplete configuration, or permalink drift.
     */
    private function feature_active(): bool {
        if ( defined( 'SITEFORT_DISABLE_MODULES' ) && SITEFORT_DISABLE_MODULES ) {
            return false;
        }

        $settings = $this->get_settings();
        if ( empty( $settings['rename_login_url_enabled'] ) || empty( $settings['rename_login_url_slug'] ) ) {
            return false;
        }

        return '' !== (string) get_option( 'permalink_structure' );
    }

    /**
     * Whether unauthenticated user registration is currently public.
     */
    private function registration_is_enabled(): bool {
        if ( ! is_multisite() ) {
            return (bool) get_option( 'users_can_register' );
        }

        $mode = strtolower( (string) get_site_option( 'registration', 'none' ) );
        return in_array( $mode, [ 'user', 'all' ], true );
    }

    /**
     * Logged-in multisite users may be allowed to create a site even when new
     * user signup is closed. Preserve that core workflow.
     */
    private function registration_request_is_allowed(): bool {
        return $this->registration_is_enabled() || ( is_multisite() && is_user_logged_in() );
    }

    /**
     * Detect the public registration and post-registration information screens
     * using WordPress's resolved action, never the untrusted raw action alone.
     */
    private function is_public_registration_context(): bool {
        $action = $this->get_effective_login_action();
        if ( $action === 'register' ) {
            return true;
        }

        return $action === 'checkemail'
            && self::read_input_text_scalar( INPUT_GET, 'checkemail' ) === 'registered';
    }

    /**
     * Return the intentionally public customer-login surface. WooCommerce My
     * Account is preferred when available; administrators can override it.
     */
    private function get_public_customer_login_url(): string {
        $fallback = home_url( '/' );
        $candidate = '';

        // Avoid this module's site_url filter re-entering while WooCommerce or
        // a public-login override resolves its page URL.
        $previous_disable       = $this->disable_filters;
        $this->disable_filters  = true;
        try {
            if ( function_exists( 'wc_get_page_permalink' ) ) {
                $candidate = (string) wc_get_page_permalink( 'myaccount' );
            }

            $candidate = (string) apply_filters(
                'sitefort_login_rename_public_login_url',
                $candidate !== '' ? $candidate : $fallback
            );
        } finally {
            $this->disable_filters = $previous_disable;
        }

        $candidate = esc_url_raw( $candidate );
        if ( $candidate === '' || ! $this->is_internal_url_target( $candidate ) ) {
            return $fallback;
        }

        return $candidate;
    }

    /**
     * Return true only for same-site (or network-site) URLs.
     *
     * Prevents private URL rewriting to external domains or alternate services on
     * the same hostname when rewriting redirects/emails.
     */
    private function is_internal_url_target( string $url ): bool {
        $parsed = wp_parse_url( $url );
        if ( ! is_array( $parsed ) ) {
            return false;
        }

        // Relative URLs are always internal.
        if ( empty( $parsed['host'] ) ) {
            return true;
        }

        $target_host = strtolower( ltrim( (string) $parsed['host'], '.' ) );
        if ( $target_host === '' ) {
            return false;
        }

        $allowed_hosts = $this->get_internal_target_hosts();
        if ( ! in_array( $target_host, $allowed_hosts, true ) ) {
            return false;
        }

        if ( ! isset( $parsed['port'] ) ) {
            return true;
        }

        $target_port = (int) $parsed['port'];
        if ( $target_port <= 0 ) {
            return false;
        }

        foreach ( $this->get_internal_target_host_ports() as $allowed ) {
            if ( $allowed['host'] === $target_host && in_array( $target_port, $allowed['ports'], true ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return the normalized set of internal hosts that may receive rewritten URLs.
     *
     * @return string[]
     */
    private function get_internal_target_hosts(): array {
        $hosts = [];

        foreach ( $this->get_internal_target_host_ports() as $allowed ) {
            $hosts[] = $allowed['host'];
        }

        return array_values( array_unique( array_filter( $hosts ) ) );
    }

    /**
     * Return the normalized set of internal hosts and their allowed ports.
     *
     * @return array<int,array{host:string,ports:int[]}>
     */
    private function get_internal_target_host_ports(): array {
        $ports_by_host = [];
        $candidates    = [
            home_url( '/' ),
            site_url( '/' ),
        ];

        if ( function_exists( 'network_home_url' ) ) {
            $candidates[] = network_home_url( '/' );
        }
        if ( function_exists( 'network_site_url' ) ) {
            $candidates[] = network_site_url( '/' );
        }

        foreach ( $candidates as $candidate ) {
            $parsed = wp_parse_url( (string) $candidate );
            if ( ! is_array( $parsed ) || empty( $parsed['host'] ) ) {
                continue;
            }

            $host = strtolower( ltrim( (string) $parsed['host'], '.' ) );
            if ( $host === '' ) {
                continue;
            }

            $port = self::infer_url_port( $parsed );
            if ( $port === null ) {
                continue;
            }

            if ( ! isset( $ports_by_host[ $host ] ) ) {
                $ports_by_host[ $host ] = [];
            }
            $ports_by_host[ $host ][] = $port;
        }

        $normalized = [];
        foreach ( $ports_by_host as $host => $ports ) {
            $normalized[] = [
                'host'  => $host,
                'ports' => array_values( array_unique( array_filter( array_map( 'intval', $ports ) ) ) ),
            ];
        }

        return $normalized;
    }

    /**
     * Infer the effective port for a parsed absolute URL.
     *
     * @param array<string,mixed> $parsed
     */
    private static function infer_url_port( array $parsed ): ?int {
        if ( isset( $parsed['port'] ) ) {
            $port = (int) $parsed['port'];
            return $port > 0 ? $port : null;
        }

        $scheme = isset( $parsed['scheme'] ) ? strtolower( (string) $parsed['scheme'] ) : '';
        if ( $scheme === 'https' ) {
            return 443;
        }
        if ( $scheme === 'http' ) {
            return 80;
        }

        return null;
    }

    /**
     * Return true when URL path points to a WordPress login endpoint.
     */
    private function is_login_endpoint_url( string $url ): bool {
        $parsed = wp_parse_url( $url );
        if ( ! is_array( $parsed ) ) {
            return false;
        }

        $path = isset( $parsed['path'] ) ? trim( (string) $parsed['path'], '/' ) : '';
        if ( $path === '' ) {
            return false;
        }

        $candidates = [ $path, trim( urldecode( $path ), '/' ) ];
        foreach ( $candidates as $candidate ) {
            $base = basename( $candidate );
            if ( $base === 'wp-login.php' || $base === 'wp-signup.php' ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Forward compatible query args from the current request.
     *
     * Text-field/key sanitizers are intentionally avoided here because:
     * 1. wp-login.php performs its own validation/sanitization on every
     *    parameter it consumes.
     * 2. sanitize_key() lowercases keys and strips special chars; this breaks
     *    plugins using camelCase keys (e.g. redirectTo) or bracket notation
     *    (e.g. data[name]).
     * 3. sanitize_text_field() strips HTML tags; this can corrupt encoded URLs
     *    or special values that plugins pass through the login flow.
     *
     * Values are parsed from the request query string and stripped of control
     * bytes before forwarding. The former query-token parameter is always
     * discarded.
     *
     * @return array<string,mixed>
     */
    private function get_safe_query_args(): array {
        $safe = self::parse_forwarded_query_args( self::read_server_route_scalar( 'QUERY_STRING' ) );
        unset( $safe[ self::LEGACY_TOKEN_VAR ] );

        return $safe;
    }

    /**
     * Read an expected request value from POST first, then GET.
     */
    private function get_request_value( string $key ): string {
        $value = self::read_input_text_scalar( INPUT_POST, $key );
        if ( $value === '' ) {
            $value = self::read_input_text_scalar( INPUT_GET, $key );
        }

        return $value;
    }

    /**
     * Resolve the current login action without relying on PHP's request_order.
     */
    private function get_request_action(): string {
        return $this->get_request_value( 'action' );
    }

    /**
     * Resolve the action after WordPress has applied key/checkemail overrides
     * and normalized unknown actions. Raw request input is not authoritative at
     * login_init and previously allowed action-confusion bypasses.
     */
    private function get_effective_login_action(): string {
        global $action;

        if ( is_string( $action ) && $action !== '' ) {
            return sanitize_key( $action );
        }

        return sanitize_key( $this->get_request_action() ?: 'login' );
    }

    // -------------------------------------------------------------------------
    // Path normalization & matching
    // -------------------------------------------------------------------------

    /**
     * Whether the current request is already using WordPress's canonical
     * public hostname.
     *
     * The custom route is intentionally host-agnostic while being matched, but
     * its handoff cookie is host-only. On an alias host, request interception
     * must therefore stand aside so the site's existing canonical redirect can
     * run. Only HTTP_HOST is considered; forwarded-host headers are not trusted
     * here because their validation belongs to the proxy layer.
     */
    private function request_uses_canonical_home_host(): bool {
        $canonical_host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
        if ( ! is_string( $canonical_host ) || '' === $canonical_host ) {
            return false;
        }

        $request_host = self::parse_http_host( self::read_server_route_scalar( 'HTTP_HOST' ) );
        if ( '' === $request_host ) {
            return false;
        }

        return hash_equals( strtolower( $canonical_host ), $request_host );
    }

    /**
     * Parse an HTTP Host header without accepting URL components or forwarded
     * host lists. Ports are allowed but deliberately ignored: cookies are
     * scoped to hosts rather than ports.
     */
    private static function parse_http_host( string $value ): string {
        $value = trim( $value );
        if ( '' === $value || false !== strpos( $value, ',' ) ) {
            return '';
        }

        $parsed = wp_parse_url( 'http://' . $value );
        if (
            ! is_array( $parsed )
            || empty( $parsed['host'] )
            || isset( $parsed['user'] )
            || isset( $parsed['pass'] )
            || isset( $parsed['query'] )
            || isset( $parsed['fragment'] )
            || ( isset( $parsed['path'] ) && '' !== $parsed['path'] )
        ) {
            return '';
        }

        return strtolower( (string) $parsed['host'] );
    }

    /**
     * Build normalized request path variants (raw, URL-decoded, SCRIPT_FILENAME)
     * to prevent URL-encoding bypasses like /%77p-login.php.
     *
     * Handles subdirectory installs by stripping the site's base path prefix.
     *
     * @return string The URL-decoded path (primary variant).
     */
    private function get_normalized_request_path(): string {
        $request_uri = self::read_server_route_scalar( 'REQUEST_URI' );

        // Normalise multiple slashes to single slashes.
        $request_uri = (string) preg_replace( '|//+|', '/', $request_uri );

        // Variant 1: raw parsed path.
        $raw = trim( (string) wp_parse_url( $request_uri, PHP_URL_PATH ), '/' );

        // Strip the site's base path for subdirectory installs (e.g. /blog/).
        $site_base = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
        if ( '' !== $site_base ) {
            $prefix = $site_base . '/';
            if ( strpos( $raw, $prefix ) === 0 ) {
                $raw = substr( $raw, strlen( $prefix ) );
            } elseif ( $raw === $site_base ) {
                $raw = '';
            }
        }

        // Variant 2: URL-decoded (catches e.g. /%77p-login.php → wp-login.php).
        $decoded = trim( self::sanitize_route_scalar( urldecode( $raw ) ), '/' );

        // Variant 3: SCRIPT_FILENAME relative to ABSPATH.
        $script = '';
        $script_filename = self::read_server_route_scalar( 'SCRIPT_FILENAME' );
        if ( $script_filename !== '' ) {
            $abspath  = rtrim( ABSPATH, '/' );
            $realpath = realpath( $script_filename );
            if ( $realpath && strpos( $realpath, $abspath ) === 0 ) {
                $script = trim( substr( $realpath, strlen( $abspath ) ), '/' );
            }
        }

        $this->path_variants = [
            'raw'     => $raw,
            'decoded' => $decoded,
            'script'  => $script,
        ];

        return $decoded;
    }

    /**
     * Check if any path variant matches the given target.
     *
     * @param string $target Path to match (e.g. 'my-login', 'wp-admin').
     * @return bool
     */
    private function path_matches( string $target ): bool {
        foreach ( $this->path_variants as $variant ) {
            if ( $variant === $target ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Match the configured public slug across trusted server-route sources.
     *
     * PATH_INFO/ORIG_PATH_INFO are only trusted when the outer request path is
     * already a canonical internal handoff like wp-login.php or index.php.
     * This preserves compatibility with rewritten hosts without treating
     * wp-login.php/<slug> as a valid public route.
     *
     * @param string   $target               Public slug to match.
     * @param string[] $allowed_script_paths Canonical script paths that may
     *                                       legally carry the slug via PATH_INFO.
     */
    private function matches_public_route_slug( string $target, array $allowed_script_paths ): bool {
        $target = trim( $target, '/' );
        if ( $target === '' ) {
            return false;
        }

        foreach ( $this->get_public_route_candidates( $allowed_script_paths ) as $candidate ) {
            if ( $candidate === $target ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Collect normalized public-route candidates from rewrite-aware server vars.
     *
     * @param string[] $allowed_script_paths Canonical script paths that may
     *                                       safely pair with PATH_INFO.
     * @return string[]
     */
    private function get_public_route_candidates( array $allowed_script_paths ): array {
        $candidates = [];

        foreach ( [ 'REQUEST_URI', 'REDIRECT_URL', 'SCRIPT_URL', 'UNENCODED_URL' ] as $key ) {
            $candidate = $this->normalize_public_route_candidate( self::read_server_route_scalar( $key ) );
            if ( $candidate !== '' ) {
                $candidates[] = $candidate;
            }
        }

        $request_path = $this->normalize_request_path_value( self::read_server_route_scalar( 'REQUEST_URI' ) );
        if ( $request_path !== '' && in_array( $request_path, $allowed_script_paths, true ) ) {
            foreach ( [ 'PATH_INFO', 'ORIG_PATH_INFO' ] as $key ) {
                $candidate = $this->normalize_request_path_value( self::read_server_route_scalar( $key ) );
                if ( $candidate !== '' ) {
                    $candidates[] = $candidate;
                }
            }
        }

        return array_values( array_unique( $candidates ) );
    }

    /**
     * Normalize a server path value for public-route matching.
     *
     * index.php/<slug> is accepted as a front-controller equivalent of /<slug>.
     */
    private function normalize_public_route_candidate( string $value ): string {
        $path = $this->normalize_request_path_value( $value );
        if ( $path === '' ) {
            return '';
        }

        if ( str_starts_with( $path, 'index.php/' ) ) {
            return trim( substr( $path, strlen( 'index.php/' ) ), '/' );
        }

        if ( $path === 'index.php' ) {
            return '';
        }

        return $path;
    }

    /**
     * Normalize a raw path/URL value relative to the site base path.
     */
    private function normalize_request_path_value( string $value ): string {
        if ( $value === '' ) {
            return '';
        }

        $value = (string) preg_replace( '|//+|', '/', $value );
        $path  = wp_parse_url( $value, PHP_URL_PATH );
        if ( ! is_string( $path ) || $path === '' ) {
            return '';
        }

        $normalized = trim( self::sanitize_route_scalar( rawurldecode( $path ) ), '/' );
        if ( $normalized === '' ) {
            return '';
        }

        $site_base = trim( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '/' );
        if ( $site_base !== '' ) {
            if ( $normalized === $site_base ) {
                return '';
            }

            $prefix = $site_base . '/';
            if ( str_starts_with( $normalized, $prefix ) ) {
                $normalized = substr( $normalized, strlen( $prefix ) );
            }
        }

        return trim( $normalized, '/' );
    }

    /**
     * Check if the request targets wp-admin/ (excluding AJAX/admin-post).
     */
    private function is_wp_admin_request(): bool {
        $excluded = [
            'wp-admin/admin-ajax.php',
            'wp-admin/admin-post.php',
            'wp-admin/load-scripts.php',  // Concatenated JS for login page.
            'wp-admin/load-styles.php',   // Concatenated CSS for login page.
        ];

        foreach ( $this->path_variants as $variant ) {
            if ( in_array( $variant, $excluded, true ) ) {
                return false;
            }
        }

        foreach ( $this->path_variants as $variant ) {
            if ( $variant === 'wp-admin' || strpos( $variant, 'wp-admin/' ) === 0 ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if the request targets wp-signup.php.
     */
    private function is_wp_signup_request(): bool {
        foreach ( $this->path_variants as $variant ) {
            if ( $variant === 'wp-signup.php' ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check if the request targets the legacy wp-register.php.
     */
    private function is_wp_register_request(): bool {
        foreach ( $this->path_variants as $variant ) {
            if ( $variant === 'wp-register.php' ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check if the request targets wp-activate.php.
     */
    private function is_wp_activate_request(): bool {
        foreach ( $this->path_variants as $variant ) {
            if ( $variant === 'wp-activate.php' ) {
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Settings
    // -------------------------------------------------------------------------

    /**
     * Read rename-login settings from the Hardening settings option.
     *
     * @return array
     */
    private function get_settings(): array {
        if ( null !== $this->settings_cache ) {
            return $this->settings_cache;
        }

        $defaults = [
            'rename_login_url_enabled'          => false,
            'rename_login_url_slug'             => '',
            'rename_login_url_register_slug'    => 'wp-signup.php',
            'rename_login_url_block_behavior'   => '404',
            'rename_login_url_redirect_url'     => '/',
        ];

        $settings = \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_HARDENING, $defaults );
        $settings = is_array( $settings ) ? wp_parse_args( $settings, $defaults ) : $defaults;

        $raw_redirect = (string) ( $settings['rename_login_url_redirect_url'] ?? $defaults['rename_login_url_redirect_url'] );
        $normalized_redirect = $this->normalize_redirect_url_setting( $raw_redirect );
        if ( $normalized_redirect === '' && trim( $raw_redirect ) === '' ) {
            $normalized_redirect = '/';
        }

        $settings['rename_login_url_register_slug'] = $this->normalize_register_slug_setting(
            (string) ( $settings['rename_login_url_register_slug'] ?? $defaults['rename_login_url_register_slug'] )
        );
        $settings['rename_login_url_block_behavior'] = $this->normalize_block_behavior_setting(
            (string) ( $settings['rename_login_url_block_behavior'] ?? $defaults['rename_login_url_block_behavior'] )
        );
        $settings['rename_login_url_redirect_url'] = $normalized_redirect;

        $this->settings_cache = $settings;

        return $this->settings_cache;
    }

    private function normalize_register_slug_setting( string $value ): string {
        $slug = trim( $value );
        if ( $slug === '' || strtolower( $slug ) === 'wp-signup.php' ) {
            return 'wp-signup.php';
        }

        return sanitize_title( $slug );
    }

    /**
     * Read a scalar request value and sanitize it for downstream checks.
     */
    private static function read_input_text_scalar( int $type, string $key ): string {
        return self::sanitize_text_request_scalar( RequestInput::scalar( $type, $key ) );
    }

	/** Require the initial reset-link shape or core's continuation cookie. */
	private function has_password_reset_handoff(): bool {
		$login = self::read_input_text_scalar( INPUT_GET, 'login' );
		$key   = self::read_input_text_scalar( INPUT_GET, 'key' );

		if ( '' !== $login && '' !== $key ) {
			return true;
		}

		if ( '' === $login || '' === $key ) {
			$cookie_name = 'wp-resetpass-' . COOKIEHASH;
			$cookie      = self::read_cookie_text_scalar( $cookie_name );
			if ( false === strpos( $cookie, ':' ) ) {
				return false;
			}
			[ $login, $key ] = explode( ':', $cookie, 2 );
		}

		if ( '' === $login || '' === $key ) {
			return false;
		}
		return '' !== $login && '' !== $key;
	}

    /**
     * Read a scalar cookie value and sanitize it for signature verification.
     */
    private static function read_cookie_text_scalar( string $key ): string {
        return self::sanitize_text_request_scalar( RequestInput::scalar( INPUT_COOKIE, $key ) );
    }

    /**
     * Callback used by filter_input() for text request values.
     */
    public static function sanitize_text_request_scalar( $value ): string {
        return is_scalar( $value ) ? sanitize_text_field( (string) $value ) : '';
    }

    /**
     * Read a scalar server value while preserving route semantics.
     */
    private static function read_server_route_scalar( string $key ): string {
        if ( ! isset( $_SERVER[ $key ] ) || ! is_scalar( $_SERVER[ $key ] ) ) {
            return '';
        }

        $value = filter_var(
            wp_unslash( (string) $_SERVER[ $key ] ),
            FILTER_CALLBACK,
            [
                'options' => [ self::class, 'sanitize_route_scalar' ],
            ]
        );

        return is_string( $value ) ? $value : '';
    }

    /**
     * Callback used by filter_input() for route and query-forwarding values.
     */
    public static function sanitize_route_scalar( $value ): string {
        if ( ! is_scalar( $value ) ) {
            return '';
        }

        $value = str_replace( "\0", '', (string) $value );
        $value = (string) preg_replace( '/[\x00-\x1F\x7F]/', '', $value );

        return $value;
    }

    /**
     * Parse query-string values that may be forwarded to wp-login.php.
     *
     * @return array<string,mixed>
     */
    private static function parse_forwarded_query_args( string $query_string ): array {
        if ( '' === $query_string ) {
            return [];
        }

        $query_args = [];
        wp_parse_str( $query_string, $query_args );

        return self::sanitize_forwarded_query_args( $query_args );
    }

    /**
     * Strip control bytes from parsed query keys and values without changing
     * plugin-defined key casing or value encoding semantics.
     *
     * @param array<mixed> $source
     * @return array<string,mixed>
     */
    private static function sanitize_forwarded_query_args( array $source ): array {
        $safe = [];

        foreach ( $source as $key => $value ) {
            $clean_key = self::sanitize_route_scalar( $key );
            if ( '' === $clean_key ) {
                continue;
            }

            if ( is_array( $value ) ) {
                $safe[ $clean_key ] = self::sanitize_forwarded_query_args( $value );
                continue;
            }

            if ( is_scalar( $value ) ) {
                $safe[ $clean_key ] = self::sanitize_route_scalar( $value );
            }
        }

        return $safe;
    }
}
