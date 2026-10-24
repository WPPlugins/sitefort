<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\Capabilities;
use SiteFort\Includes\SecretManager;
use WP_Error;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Administrative 2FA actions shared by the REST API, WP-CLI, and the Users screen. Callers enforce permissions. */
final class EnrollmentActions {

	private const REMINDER_COOLDOWN = 12 * HOUR_IN_SECONDS;
	public const REMINDER_META      = 'sitefort_2fa_reminded_at';

	public static function reminder_meta_key(): string {
		return self::REMINDER_META . '_' . InstallationScope::owner_blog_id();
	}

	/** @return string[] Allowed methods the account can use; email needs an address on file. */
	public static function available_methods( \WP_User $user ): array {
		return array_values( array_filter( TwoFactor::allowed_methods( EnrollmentStatus::settings() ), static fn( string $method ): bool => 'email' !== $method || '' !== (string) $user->user_email ) );
	}

	/**
	 * Save an unconfirmed setup for the chosen method. Callers confirm the account owner first.
	 *
	 * @return array{secret:?string}|WP_Error Plain TOTP secret to show once, null for email.
	 */
	public static function begin_setup( \WP_User $user, string $method ) {
		if ( ! in_array( $method, self::available_methods( $user ), true ) ) {
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'This two-factor method is not allowed by your administrator.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}
		if ( EnrollmentStore::is_enrolled( EnrollmentStore::get_row( $user->ID ) ) ) {
			return new WP_Error(
				'sitefort_2fa_already_enabled',
				__( '2FA is already set up. To use a different method, change it in your 2FA settings.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$secret = 'totp' === $method ? TOTPProvider::generate_secret() : null;
		try {
			$saved = \SiteFort\Includes\MasterKey::encryption_scope( static fn(): bool => EnrollmentStore::start_setup(
				$user->ID,
				$method,
				null === $secret ? null : SecretManager::encrypt( $secret, TOTPProvider::SECRET_CONTEXT )
			) );
		} catch ( \SodiumException | \RuntimeException $e ) {
			return new WP_Error( 'sitefort_2fa_setup_error', __( '2FA setup couldn’t start. Try again.', 'sitefort' ), [ 'status' => 500 ] );
		}

		if ( ! $saved ) {
			return new WP_Error( 'sitefort_2fa_setup_error', __( 'Two-factor setup could not be saved. Please try again.', 'sitefort' ), [ 'status' => 500 ] );
		}

		return [ 'secret' => $secret ];
	}

	/**
	 * Verify the first code for a pending setup and turn 2FA on.
	 *
	 * @return true|WP_Error
	 */
	public static function confirm_setup( \WP_User $user, string $code ) {
		$row = EnrollmentStore::get_row( $user->ID );
		if ( ! $row || ( 'totp' === $row->method && empty( $row->totp_secret ) ) ) {
			return new WP_Error(
				'sitefort_2fa_not_setup',
				__( 'Two-factor authentication has not been set up. Please run setup first.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}
		if ( EnrollmentStore::is_enrolled( $row ) ) {
			return new WP_Error(
				'sitefort_2fa_already_enabled',
				__( 'Two-factor authentication is already enabled.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$method = EnrollmentStore::method_of( $row );
		if ( ! in_array( $method, self::available_methods( $user ), true ) ) {
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'This two-factor method is no longer allowed by your administrator. Start setup again with an available method.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		if ( 'email' === $method ) {
			$verified = EmailOTPProvider::verify_setup_code( $user->ID, $code );
		} else {
			$secret = SecretManager::decrypt( $row->totp_secret, TOTPProvider::SECRET_CONTEXT );
			if ( false === $secret ) {
				return new WP_Error(
					'sitefort_2fa_decrypt_error',
					__( 'Your authenticator setup couldn’t be read. Contact your site administrator.', 'sitefort' ),
					[ 'status' => 500 ]
				);
			}
			$verified = TOTPProvider::verify_code( $secret, $code );
		}

		if ( ! $verified ) {
			return new WP_Error(
				'sitefort_2fa_invalid_code',
				__( 'Invalid verification code. Please try again.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}
		if ( ! EnrollmentStore::confirm_setup( $user->ID, $row ) ) {
			return new WP_Error(
				'sitefort_2fa_activation_failed',
				__( 'Two-factor authentication could not be enabled. Please try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		EnrollmentStatus::clear_deadline( $user->ID );
		SessionAssurance::mark_current_session( $user->ID );
		do_action( 'sitefort_2fa_enrolled', $user->ID, [
			'username'                 => $user->user_login,
			'method'                   => $method,
			'recovery_codes_remaining' => RecoveryCodes::get_remaining_count( $user->ID ),
		] );

		return true;
	}

	/** @return array{enforced:bool}|WP_Error */
	public static function reset( \WP_User $target, ?\WP_User $actor ) {
		return EnrollmentStore::with_lock( $target->ID, static function () use ( $target, $actor ) {
			$row = EnrollmentStore::get_row( $target->ID );
			if ( ! EnrollmentStore::is_enrolled( $row ) ) {
				return new WP_Error(
					'sitefort_2fa_not_enabled',
					__( 'Two-factor authentication is not set up for this account.', 'sitefort' ),
					[ 'status' => 400 ]
				);
			}
			$settings = EnrollmentStatus::settings();
			$enforced = EnrollmentStatus::is_role_enforced( $target, $settings );
			if ( ( $enforced && ! EnrollmentStatus::set_deadline( $target->ID, time() ) ) || ! EnrollmentStore::clear( $target->ID ) ) {
				return new WP_Error(
					'sitefort_2fa_reset_failed',
					__( 'Two-factor authentication could not be reset. Refresh and try again.', 'sitefort' ),
					[ 'status' => 500 ]
				);
			}

			do_action( 'sitefort_2fa_reset_by_admin', $target->ID, [
				'username'        => $target->user_login,
				'previous_method' => EnrollmentStore::method_of( $row ),
				'actor'           => $actor ? $actor->user_login : 'WP-CLI',
			] );
			AccountNotices::reset_by_admin( $target, $actor );

			return [ 'enforced' => $enforced ];

		} );
	}

	/** @return true|WP_Error */
	public static function set_deadline( \WP_User $target, int $days, ?\WP_User $actor ) {
		return EnrollmentStore::with_lock( $target->ID, static function () use ( $target, $days, $actor ) {
			$settings = EnrollmentStatus::settings();
			$status   = EnrollmentStatus::for_user( $target, $settings, EnrollmentStore::get_row( $target->ID ) );
			if ( ! in_array( $status['status'], [ EnrollmentStatus::GRACE, EnrollmentStatus::OVERDUE ], true ) ) {
				return new WP_Error(
					'sitefort_2fa_grace_not_applicable',
					__( 'A grace period applies only to accounts that require two-factor authentication and have not set it up.', 'sitefort' ),
					[ 'status' => 400 ]
				);
			}

			$days = max( 1, min( 30, $days ) );
			if ( ! EnrollmentStatus::set_deadline( $target->ID, time() + $days * DAY_IN_SECONDS ) ) {
				return new WP_Error( 'sitefort_2fa_grace_failed', __( 'The setup deadline could not be changed.', 'sitefort' ), [ 'status' => 500 ] );
			}

			do_action( 'sitefort_2fa_grace_extended', $target->ID, [
				'username' => $target->user_login,
				'days'     => $days,
				'actor'    => $actor ? $actor->user_login : 'WP-CLI',
			] );

			return true;

		} );
	}

	/**
	 * Email setup reminders to accounts the current user can manage that still owe setup and were not reminded recently.
	 *
	 * @param int[] $user_ids
	 * @return array{sent:int,cooldown:int,not_required:int,not_allowed:int,failed:int}
	 */
	public static function remind_many( array $user_ids, array $settings ): array {
		$counts = [ 'sent' => 0, 'cooldown' => 0, 'not_required' => 0, 'not_allowed' => 0, 'failed' => 0 ];
		foreach ( array_unique( array_filter( array_map( 'absint', $user_ids ) ) ) as $user_id ) {
			$user = get_userdata( $user_id );
			$result = $user instanceof \WP_User && Capabilities::can_edit_user_account( $user_id ) ? self::remind( $user, $settings ) : 'not_allowed';
			++$counts[ $result ];
		}

		return $counts;
	}

	/** @return string One of the remind_many() count keys. */
	private static function remind( \WP_User $user, array $settings ): string {
		$result = EnrollmentStore::with_lock( $user->ID, static function () use ( $user, $settings ): string {
			$status = EnrollmentStatus::for_user( $user, $settings, EnrollmentStore::get_row( $user->ID ) );
			if ( ! in_array( $status['status'], [ EnrollmentStatus::GRACE, EnrollmentStatus::OVERDUE ], true ) ) {
				return 'not_required';
			}
			if ( ( time() - (int) get_user_meta( $user->ID, self::reminder_meta_key(), true ) ) < self::REMINDER_COOLDOWN ) {
				return 'cooldown';
			}
			if ( ! AccountNotices::reminder( $user, $status, $settings ) ) {
				return 'failed';
			}

			update_user_meta( $user->ID, self::reminder_meta_key(), time() );
			do_action( 'sitefort_2fa_reminder_sent', $user->ID, [ 'username' => $user->user_login ] );

			return 'sent';
		} );

		return is_string( $result ) ? $result : 'failed';
	}

	/** @param array{sent:int,cooldown:int,not_required:int,not_allowed:int,failed:int} $counts */
	public static function reminder_summary( array $counts ): string {
		$parts = [
			$counts['sent'] > 0
				? sprintf( /* translators: %s: number of reminders sent. */ _n( '%s reminder sent.', '%s reminders sent.', $counts['sent'], 'sitefort' ), number_format_i18n( $counts['sent'] ) )
				: __( 'No reminders sent.', 'sitefort' ),
		];
		if ( $counts['cooldown'] > 0 ) {
			$parts[] = sprintf( /* translators: %s: number of users. */ _n( '%s user was already reminded in the last 12 hours.', '%s users were already reminded in the last 12 hours.', $counts['cooldown'], 'sitefort' ), number_format_i18n( $counts['cooldown'] ) );
		}
		if ( $counts['not_required'] > 0 ) {
			$parts[] = sprintf( /* translators: %s: number of users. */ _n( '%s user does not need 2FA setup.', '%s users do not need 2FA setup.', $counts['not_required'], 'sitefort' ), number_format_i18n( $counts['not_required'] ) );
		}
		if ( $counts['not_allowed'] > 0 ) {
			$parts[] = sprintf( /* translators: %s: number of users. */ _n( '%s user cannot be managed with the current permissions.', '%s users cannot be managed with the current permissions.', $counts['not_allowed'], 'sitefort' ), number_format_i18n( $counts['not_allowed'] ) );
		}
		if ( $counts['failed'] > 0 ) {
			$parts[] = sprintf( /* translators: %s: number of reminder emails. */ _n( '%s email could not be sent. Check the site email delivery settings.', '%s emails could not be sent. Check the site email delivery settings.', $counts['failed'], 'sitefort' ), number_format_i18n( $counts['failed'] ) );
		}

		return implode( ' ', $parts );
	}
}
