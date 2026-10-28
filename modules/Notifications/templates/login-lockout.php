<?php

/**
 * Login lockout notification template. Sent to the notification recipients
 * (site administrators), not to the locked-out visitor.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['identifier'] (string)
 * - $data['type'] (string: ip|user)
 * - $data['reason'] (string: threshold|admin_username_attempt)
 * - $data['attempted_username'] (string) Username typed on the attempt that tripped the lockout.
 * - $data['source_ip'], $data['user_agent'] (string) Where that attempt came from.
 * - $data['lockout_duration'] (string, optional)
 * - $data['detection_window'] (string, optional)
 * - $data['threshold'] (string, optional)
 * - $data['detected_at'] (string, optional)
 * - $data['unlock_url'] (string, optional)
 * - $data['unlock_valid_for'] (string, optional)
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$sitefort_text = static function ( string $key ) use ( $data ): string {
	return isset( $data[ $key ] ) && is_scalar( $data[ $key ] ) ? trim( (string) $data[ $key ] ) : '';
};

$sitefort_site_name        = $sitefort_text( 'site_name' );
$sitefort_identifier       = '' !== $sitefort_text( 'identifier' ) ? $sitefort_text( 'identifier' ) : __( 'Unavailable', 'sitefort' );
$sitefort_is_account       = 'user' === sanitize_key( $sitefort_text( 'type' ) );
$sitefort_lockout_duration = $sitefort_text( 'lockout_duration' );
$sitefort_detection_window = $sitefort_text( 'detection_window' );
$sitefort_threshold        = $sitefort_text( 'threshold' );
$sitefort_detected_at      = $sitefort_text( 'detected_at' );
$sitefort_unlock_url       = $sitefort_text( 'unlock_url' );
$sitefort_unlock_valid_for = $sitefort_text( 'unlock_valid_for' );
$sitefort_attempted        = $sitefort_text( 'attempted_username' );
$sitefort_source_ip        = $sitefort_text( 'source_ip' );
$sitefort_user_agent       = $sitefort_text( 'user_agent' );
$sitefort_admin_probe      = 'admin_username_attempt' === $sitefort_text( 'reason' );
$sitefort_second_factor    = 'two_factor_failures' === $sitefort_text( 'reason' );
$sitefort_known_account    = $sitefort_is_account && '1' === $sitefort_text( 'account_exists' );

$sitefort_account_format = /* translators: 1: username, 2: site name. */ __( 'Sign-ins to account %1$s on %2$s were temporarily blocked after repeated failed attempts.', 'sitefort' );
$sitefort_ip_format      = /* translators: 1: IP address, 2: site name. */ __( 'Sign-ins from IP address %1$s to %2$s were temporarily blocked after repeated failed attempts.', 'sitefort' );
$sitefort_summary_format = $sitefort_is_account ? $sitefort_account_format : $sitefort_ip_format;
$sitefort_summary       = $sitefort_admin_probe
	? __( 'A sign-in attempt using the nonexistent username "admin" triggered an automatic block.', 'sitefort' )
	: sprintf( $sitefort_summary_format, $sitefort_identifier, $sitefort_site_name );
$sitefort_preheader     = $sitefort_summary;

$sitefort_limit = $sitefort_threshold;
if ( '' !== $sitefort_threshold && '' !== $sitefort_detection_window ) {
	$sitefort_limit = sprintf( /* translators: 1: failed attempt count, e.g. "5 failed login attempts", 2: time window, e.g. "5 mins". */ __( '%1$s within %2$s', 'sitefort' ), $sitefort_threshold, $sitefort_detection_window );
}
?>
<h1><?php esc_html_e( 'Sign-ins temporarily blocked', 'sitefort' ); ?></h1>

<p class="intro-copy">
	<?php if ( $sitefort_admin_probe ) : ?>
		<?php echo esc_html( $sitefort_summary ); ?>
	<?php else : ?>
		<?php printf( esc_html( $sitefort_summary_format ), '<strong>' . esc_html( $sitefort_identifier ) . '</strong>', '<strong>' . esc_html( $sitefort_site_name ) . '</strong>' ); ?>
	<?php endif; ?>
</p>

<?php if ( $sitefort_known_account ) : ?>
<p>
	<?php
	echo $sitefort_second_factor
		? esc_html__( 'The last failed attempt used the correct password with a wrong two-factor code, so the password may be known to someone else. The block applies to every browser. Change the account password.', 'sitefort' )
		: esc_html__( 'Browsers that previously signed in to this account are not affected.', 'sitefort' );
	?>
</p>
<?php endif; ?>

<table class="meta-table" role="presentation">
	<tr>
		<td class="meta-label"><?php echo $sitefort_is_account ? esc_html__( 'Account', 'sitefort' ) : esc_html__( 'IP address', 'sitefort' ); ?></td>
		<td class="meta-value"><span class="mono-pill"><?php echo esc_html( $sitefort_identifier ); ?></span></td>
	</tr>
	<?php if ( ! $sitefort_is_account && '' !== $sitefort_attempted ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Username tried', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( $sitefort_attempted ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( $sitefort_is_account && '' !== $sitefort_source_ip ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Last attempt from', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( $sitefort_source_ip ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( $sitefort_admin_probe ) : ?>
	<tr>
		<td class="meta-label" style="vertical-align: top;"><?php esc_html_e( 'Reason', 'sitefort' ); ?></td>
		<td class="meta-value"><?php esc_html_e( 'Tried the username "admin", which doesn\'t exist on this site. Blocked on the first attempt.', 'sitefort' ); ?></td>
	</tr>
	<?php elseif ( '' !== $sitefort_limit ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Limit reached', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( $sitefort_limit ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( '' !== $sitefort_lockout_duration ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Blocked for', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( $sitefort_lockout_duration ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( '' !== $sitefort_detected_at ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Time', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::display_time( $sitefort_detected_at ) ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( '' !== $sitefort_user_agent ) : ?>
	<tr>
		<td class="meta-label" style="vertical-align: top;"><?php esc_html_e( 'User agent', 'sitefort' ); ?></td>
		<td class="meta-value mono-value"><?php echo esc_html( $sitefort_user_agent ); ?></td>
	</tr>
	<?php endif; ?>
</table>

<p>
	<?php
	if ( '' !== $sitefort_lockout_duration ) {
		printf( /* translators: %s: lockout duration, e.g. "30 mins". */ esc_html__( 'This block expires automatically after %s.', 'sitefort' ), esc_html( $sitefort_lockout_duration ) );
	} else {
		esc_html_e( 'This block expires automatically.', 'sitefort' );
	}
	if ( '' !== $sitefort_unlock_url ) {
		echo ' ';
		esc_html_e( 'If you recognize the activity, review the details before removing the block.', 'sitefort' );
	}
	?>
</p>

<?php if ( '' !== $sitefort_unlock_url ) : ?>
<div class="btn-container">
	<a href="<?php echo esc_url( $sitefort_unlock_url ); ?>" class="btn"><?php esc_html_e( 'Review and unlock', 'sitefort' ); ?></a>
</div>

<div class="alert-warn" style="margin-bottom: 0;">
	<?php
	if ( '' !== $sitefort_unlock_valid_for ) {
		printf( /* translators: %s: unlock link validity, e.g. "1 hour". */ esc_html__( 'The unlock link works without signing in and expires in about %s. Do not forward this email; anyone with the link can use it.', 'sitefort' ), esc_html( $sitefort_unlock_valid_for ) );
	} else {
		esc_html_e( 'The unlock link works without signing in. Do not forward this email; anyone with the link can use it.', 'sitefort' );
	}
	?>
</div>
<?php endif; ?>
