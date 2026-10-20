<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Bundled signing keys for scan policies and verdict receipts. */
final class HashCacheProof {
	private const PUBLIC_KEYS_B64 = [
		1 => '7L4sTdGZPOtFe6bpLg9iOaXOufrafl2G88GlAGr4zN0=',
		2 => 'J6BSai7dmtgnfQLYsfgnnDfl0Z8zoaajhB4W+txTrBI=',
	];

	/** @return array<int,string> Key ID to base64-encoded Ed25519 public key. */
	public static function bundled_keys(): array {
		return self::PUBLIC_KEYS_B64;
	}
}
