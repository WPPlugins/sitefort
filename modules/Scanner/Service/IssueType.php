<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Service;

if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Issue type constants and helpers.
 *
 * Replaces the PHP 8.1 enum so the plugin runs on PHP 7.4+.
 */
class IssueType {

    public const MALWARE        = 'malware';
    public const USER           = 'user';
    public const VULNERABILITY  = 'vulnerability';
    public const INTEGRITY      = 'integrity';
    public const FAKE_IMAGE     = 'fake_image';
    public const CONTENT        = 'content';
    public const BLOCKLIST      = 'blocklist';
    public const SKIPPED        = 'skipped';
    public const SYSTEM_ERROR   = 'system_error';
    public const SENSITIVE_DATA = 'sensitive_data';
    public const UNKNOWN        = 'unknown';

    /** @var string */
    public $value;

    /** @var string[] All known type strings. */
    private static $all = [
        self::MALWARE,
        self::USER,
        self::VULNERABILITY,
        self::INTEGRITY,
        self::FAKE_IMAGE,
        self::CONTENT,
        self::BLOCKLIST,
        self::SKIPPED,
        self::SYSTEM_ERROR,
        self::SENSITIVE_DATA,
        self::UNKNOWN,
    ];

    /**
     * Informational types: shown in the findings list as low-severity notices,
     * but never counted toward active-issue totals or alerts.
     *
     * @return string[]
     */
    public static function informationalTypes(): array {
        return [ self::SYSTEM_ERROR, self::SKIPPED ];
    }

    private function __construct( string $value ) {
        $this->value = $value;
    }

    /**
     * Build an instance from a string value, or null if unrecognised.
     *
     * @param string $value
     * @return self|null
     */
    public static function tryFrom( string $value ) {
        if ( in_array( $value, self::$all, true ) ) {
            return new self( $value );
        }
        return null;
    }

    /**
     * Get the recommended UI layout for this type.
     *
     * @return string
     */
    public function getLayout(): string {
        switch ( $this->value ) {
            case self::MALWARE:
                return 'malware_card';
            case self::USER:
                return 'user_card';
            case self::VULNERABILITY:
                return 'vulnerability_card';
            case self::INTEGRITY:
                return 'integrity_card';
            case self::FAKE_IMAGE:
                return 'integrity_card';
            case self::CONTENT:
                return 'content_card';
            case self::BLOCKLIST:
                return 'blocklist_card';
            default:
                return 'generic_card';
        }
    }

    /**
     * Get the human-readable label.
     *
     * @return string
     */
	    public function label(): string {
	        switch ( $this->value ) {
            case self::MALWARE:
                return __('Malware', 'sitefort');
            case self::USER:
                return __('User Identity', 'sitefort');
            case self::VULNERABILITY:
                return __('Vulnerability', 'sitefort');
	            case self::INTEGRITY:
	                return __('File Integrity', 'sitefort');
	            case self::FAKE_IMAGE:
	                return __('Suspicious Image', 'sitefort');
	            case self::CONTENT:
	                return __('Content Safety', 'sitefort');
            case self::BLOCKLIST:
                return __('Reputation & Blocklist', 'sitefort');
            case self::SKIPPED:
                return __('Skipped Item', 'sitefort');
            case self::SYSTEM_ERROR:
                return __('Scan Notice', 'sitefort');
            case self::SENSITIVE_DATA:
                return __('Sensitive Data Exposure', 'sitefort');
            default:
                return __('Other Issue', 'sitefort');
        }
    }
}
