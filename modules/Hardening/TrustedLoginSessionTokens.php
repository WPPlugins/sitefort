<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Revoke browser trust when core destroys all or other sessions. */
final class TrustedLoginSessionTokens extends \WP_User_Meta_Session_Tokens {
	protected function destroy_other_sessions( $verifier ) {
		TrustedLoginBrowser::revoke( (int) $this->user_id );
		parent::destroy_other_sessions( $verifier );
	}

	protected function destroy_all_sessions() {
		TrustedLoginBrowser::revoke( (int) $this->user_id );
		parent::destroy_all_sessions();
	}

	public static function drop_sessions() {
		TrustedLoginBrowser::revoke_all();
		parent::drop_sessions();
	}
}
