<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\SiteIdentity;
use SiteFort\Modules\Notifications\NotificationService;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Security notices sent to the account owner, separate from admin notification recipients. */
final class AccountNotices {

	public static function reset_by_admin( \WP_User $user, ?\WP_User $actor ): bool {
		$site = SiteIdentity::name();
		$message = sprintf( /* translators: %s: site name. */ __( 'An administrator reset two-factor authentication for your account on %s.', 'sitefort' ), $site );
		$message .= ' ' . ( EnrollmentStatus::is_role_enforced( $user, EnrollmentStatus::settings() )
			? __( 'Set up 2FA again before continuing at your next sign-in or visit to a protected page.', 'sitefort' )
			: __( 'You can set up 2FA again from your account settings.', 'sitefort' ) );

		return self::send(
			$user,
			'reset',
			__( 'Two-factor authentication was reset', 'sitefort' ),
			$message,
			[ 'Reset by' => $actor ? $actor->display_name : 'WP-CLI' ],
			__( 'If you did not ask for this reset, change your password and contact the site administrator.', 'sitefort' ),
			true
		);
	}

	public static function method_changed( \WP_User $user, string $previous, string $current ): bool {
		$site = SiteIdentity::name();
		$replacing_app = 'totp' === $previous && 'totp' === $current;
		$message = $replacing_app
			? sprintf( /* translators: %s: site name. */ __( 'The authenticator app for your account on %s was replaced. Trusted browsers will require verification at the next sign-in.', 'sitefort' ), $site )
			: sprintf( /* translators: 1: site name, 2: previous method, 3: new method. */ __( 'The two-factor sign-in method for your account on %1$s changed from %2$s to %3$s. Trusted browsers will require verification at the next sign-in.', 'sitefort' ), $site, self::method_label( $previous ), self::method_label( $current ) );

		return self::send(
			$user,
			'method_changed',
			$replacing_app ? __( 'Authenticator app replaced', 'sitefort' ) : __( 'Two-factor sign-in method changed', 'sitefort' ),
			$message,
			[],
			__( 'If you did not make this change, change your password and contact the site administrator.', 'sitefort' ),
			false
		);
	}

	public static function disabled( \WP_User $user, ?int $deadline = null ): bool {
		$message = sprintf( /* translators: %s: site name. */ __( 'Two-factor authentication was turned off for your account on %s.', 'sitefort' ), SiteIdentity::name() );
		if ( null !== $deadline ) {
			$message .= ' ' . ( $deadline > time()
				? sprintf( /* translators: %s: setup deadline date, time, and timezone. */ __( 'Set up 2FA again by %s.', 'sitefort' ), NotificationService::display_time( $deadline ) )
				: __( 'Set up 2FA again before continuing to protected pages.', 'sitefort' ) );
		}

		return self::send(
			$user,
			'disabled',
			__( 'Two-factor authentication turned off', 'sitefort' ),
			$message,
			[],
			__( 'If you did not make this change, change your password and turn two-factor authentication back on.', 'sitefort' ),
			true
		);
	}

	/**
	 * @param array{status:string,deadline:?int} $status
	 */
	public static function reminder( \WP_User $user, array $status, array $settings ): bool {
		$site = SiteIdentity::name();

		if ( EnrollmentStatus::OVERDUE === $status['status'] ) {
			$timing = __( 'Your setup deadline has passed. Set up 2FA to access protected pages.', 'sitefort' );
		} elseif ( null !== $status['deadline'] ) {
			$timing = sprintf( /* translators: %s: deadline date, time, and timezone. */ __( 'Complete setup by %s. After this deadline, you must set up 2FA to access protected pages.', 'sitefort' ), NotificationService::display_time( $status['deadline'] ) );
		} else {
			$days   = (int) ( $settings['grace_period_days'] ?? 3 );
			$timing = 0 === $days
				? __( 'Complete setup at your next sign-in or visit to a protected page, before you can continue.', 'sitefort' )
				: sprintf( /* translators: %d: number of days to complete 2FA setup. */ _n( 'You have %d day to complete setup, starting when you next sign in or visit a protected page.', 'You have %d days to complete setup, starting when you next sign in or visit a protected page.', $days, 'sitefort' ), $days );
		}

		return self::send(
			$user,
			'reminder',
			__( 'Set up two-factor authentication', 'sitefort' ),
			sprintf( /* translators: %s: site name. */ __( 'Two-factor authentication (2FA) is required for your account on %s.', 'sitefort' ), $site ),
			[],
			'',
			false,
			[
				'cta_url'      => self::account_url( $user ),
				'cta_label'    => __( 'Set up 2FA', 'sitefort' ),
				'setup_timing' => $timing,
			]
		);
	}

	public static function account_url( \WP_User $user ): string {
		if ( function_exists( 'wc_get_account_endpoint_url' ) && ! user_can( $user, 'edit_posts' ) ) {
			return wc_get_account_endpoint_url( 'sitefort-2fa' ) . '#sitefort-2fa-setup';
		}

		return admin_url( 'profile.php#sitefort-2fa-setup' );
	}

	/**
	 * @param array<string,string> $details
	 * @param array<string,string> $template_data
	 */
	private static function send( \WP_User $user, string $type, string $label, string $message, array $details, string $note, bool $with_request, array $template_data = [] ): bool {
		if ( '' === (string) $user->user_email || ! apply_filters( 'sitefort_2fa_account_notice_enabled', true, $type, $user ) ) {
			return false;
		}

		$rows = [ 'Account' => $user->user_login ] + $details;
		if ( 'reminder' !== $type ) {
			$rows['Time'] = current_time( 'mysql' );
		}
		if ( $with_request ) {
			$actor = NotificationService::request_actor();
			if ( ! empty( $actor['ip'] ) ) {
				$rows['IP address'] = (string) $actor['ip'];
			}
		}

		$site    = SiteIdentity::name();
		$subject = sprintf( /* translators: 1: site name, 2: email subject. */ __( '[%1$s] %2$s', 'sitefort' ), $site, $label );
		$data    = NotificationService::build_template_data( $label, [
			'audience'      => 'user',
			'message'       => $message,
			'details'       => $rows,
			'security_note' => $note,
		] + $template_data );

		$template = 'reminder' === $type ? 'two-factor-reminder.php' : 'generic.php';
		$html = NotificationService::render_template_file( SITEFORT_PLUGIN_DIR . 'modules/Notifications/templates/' . $template, $data );

		return NotificationService::send_html_mail( $user->user_email, $subject, $html, $site );
	}

	private static function method_label( string $method ): string {
		return 'email' === $method ? __( 'email code', 'sitefort' ) : __( 'authenticator app', 'sitefort' );
	}
}
