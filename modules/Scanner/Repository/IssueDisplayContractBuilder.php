<?php

declare(strict_types=1);

/**
 * Builds scanner finding display data and permitted actions.
 */

namespace SiteFort\Modules\Scanner\Repository;

use SiteFort\Includes\Capabilities;
use SiteFort\Includes\SitePathResolver;
use SiteFort\Modules\Scanner\Service\IssueType;
use SiteFort\Modules\Scanner\Service\ExternalDestinationPresenter;
use SiteFort\Modules\Scanner\Service\MalwareFindingFormatter;
use SiteFort\Modules\Scanner\Service\SiteReputationPresenter;
use SiteFort\Modules\Cloud\Services\IntelFeedStore;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class IssueDisplayContractBuilder {
    private const REPAIR_UPGRADE_URL     = 'https://securewp.net/pricing/#plan';

    /**
     * WordPress-managed files that live at the install root and should be
     * treated as core-owned assets for display/action policy decisions.
     */
    private const KNOWN_ROOT_CORE_FILES = [
        'index.php',
        'license.txt',
        'readme.html',
        'wp-activate.php',
        'wp-blog-header.php',
        'wp-comments-post.php',
        'wp-config-sample.php',
        'wp-config.php',
        'wp-cron.php',
        'wp-links-opml.php',
        'wp-load.php',
        'wp-login.php',
        'wp-mail.php',
        'wp-settings.php',
        'wp-signup.php',
        'wp-trackback.php',
        'xmlrpc.php',
    ];

    private static function normalize_row_data( array $row ): array {
        if ( isset( $row['data'] ) && is_array( $row['data'] ) ) {
            return $row['data'];
        }

        if ( isset( $row['data'] ) && is_string( $row['data'] ) && $row['data'] !== '' ) {
            $decoded = json_decode( $row['data'], true );
            if ( is_array( $decoded ) ) {
                return $decoded;
            }
        }

        return [];
    }

	private static function build_external_domain_subject( array $data ): array {
		$blog_id = (int) ( $data['blog_id'] ?? 0 );
		if ( is_multisite() && $blog_id > 0 && $blog_id !== (int) get_current_blog_id() && get_site( $blog_id ) ) {
			switch_to_blog( $blog_id );
			try {
				return self::build_external_domain_subject( $data );
			} finally {
				restore_current_blog();
			}
		}
		$entity_type = sanitize_key( (string) ( $data['entity_type'] ?? '' ) );
		if ( $entity_type === 'post' ) {
			$post_id = max( 0, (int) ( $data['post_id'] ?? 0 ) );
			$post = $post_id > 0 && ( ! is_multisite() || $blog_id <= 0 || get_site( $blog_id ) ) ? get_post( $post_id ) : null;
			if ( $post instanceof \WP_Post ) {
				$post_type = get_post_type_object( $post->post_type );
				$label = $post_type && isset( $post_type->labels->singular_name )
					? (string) $post_type->labels->singular_name
					: ( $post->post_type === 'page' ? __('Page', 'sitefort') : __('Post', 'sitefort') );
				$permalink = get_permalink( $post );
				$permalink = is_string( $permalink ) ? $permalink : '';
				$title = trim( get_the_title( $post ) );
				$subject = [
					'label' => __( 'Affected URL', 'sitefort' ),
					'value' => $permalink !== '' ? $permalink : sprintf( '%s #%d', $label, $post_id ),
					'type' => $permalink !== '' ? 'url' : 'text',
					'subtitle' => $title !== '' ? $title : sprintf( '%s #%d', $label, $post_id ),
				];
				if ( $permalink !== '' ) {
					$subject['href'] = $permalink;
				}
				if ( current_user_can( 'edit_post', $post_id ) ) {
					$subject['edit_url'] = admin_url( 'post.php?post=' . $post_id . '&action=edit' );
				}
				$modified_at = get_post_modified_time( 'U', true, $post );
				if ( is_numeric( $modified_at ) && (int) $modified_at > 0 ) {
					$subject['last_modified'] = (int) $modified_at;
				}
				return $subject;
			}

			return [
				'label' => __( 'Affected URL', 'sitefort' ),
				'value' => sprintf( /* translators: %d: post ID. */ __('Content #%d (no longer available)', 'sitefort'), $post_id ),
				'type' => 'text',
				'subtitle' => sprintf( /* translators: %d: post ID. */ __('Content #%d', 'sitefort'), $post_id ),
			];
		}

		if ( $entity_type === 'option' ) {
			$option_name = trim( (string) ( $data['option_name'] ?? '' ) );
			return [
				'label' => __( 'Option Name', 'sitefort' ),
				'value' => $option_name !== '' ? $option_name : __('Unknown WordPress option', 'sitefort'),
				'type' => 'text',
				'subtitle' => $option_name !== '' ? $option_name : __('Unknown', 'sitefort'),
			];
		}

		return [
			'label' => __( 'Affected Item', 'sitefort' ),
			'value' => 'WordPress Database',
			'type' => 'text',
			'subtitle' => 'WordPress Database',
		];
	}

    private static function resolve_subject_label( string $category, array $data, string $location_type ): string {
        switch ( $category ) {
            case 'malware':
            case 'integrity':
            case 'sensitive_data':
            case 'skipped':
            case 'failed':
                return __('File', 'sitefort');
            case 'vulnerability':
            case 'vulnerability_group':
                return __('Vulnerability', 'sitefort');
            case 'user':
                return __('Username', 'sitefort');
            case 'blocklist':
                if ( isset( $data['ip'] ) ) {
                    return __('Server IP', 'sitefort');
                }
                return __('Domain', 'sitefort');
            case 'content':
                $table = sanitize_key( (string) ( $data['table'] ?? '' ) );
                if ( $table === 'posts' || $table === 'postmeta' ) {
                    $post_id = (int) ( $data['post_id'] ?? 0 );
                    $post_type = $post_id > 0 ? get_post_type( $post_id ) : null;
                    if ( $post_type === 'page' ) {
                        return __('Page', 'sitefort');
                    }
                    if ( $post_type === 'post' ) {
                        return __('Post', 'sitefort');
                    }
                    if ( is_string( $post_type ) && $post_type !== '' ) {
                        $post_type_object = get_post_type_object( $post_type );
                        if ( $post_type_object && isset( $post_type_object->labels->singular_name ) ) {
                            return (string) $post_type_object->labels->singular_name;
                        }
                    }
                    return __('Content', 'sitefort');
                }
                if ( $table === 'comments' ) {
                    return __('Comment', 'sitefort');
                }
                if ( $table === 'options' ) {
                    return __( 'WordPress option', 'sitefort' );
                }
                if ( $location_type === 'url' ) {
                    return 'URL';
                }
                return __('Database', 'sitefort');
            case 'hardening':
                return $location_type === 'url' ? 'URL' : __('Setting', 'sitefort');
            default:
                return __('Item', 'sitefort');
        }
    }

    private static function normalize_relative_file_path( string $file_path ): string {
        $normalized = ltrim( wp_normalize_path( $file_path ), '/' );
        $root       = ltrim( wp_normalize_path( trailingslashit( ABSPATH ) ), '/' );

        if ( $root !== '' && strpos( $normalized, $root ) === 0 ) {
            $normalized = ltrim( substr( $normalized, strlen( $root ) ), '/' );
        }

        return $normalized;
    }

    private static function get_server_config_relative_files(): array {
        $files = [ '.htaccess', '.user.ini' ];
        $user_ini_filename = SitePathResolver::get_user_ini_filename();
        if ( $user_ini_filename !== '' ) {
            $files[] = $user_ini_filename;
        }

        return array_values( array_unique( $files ) );
    }

    private static function is_root_level_file( string $relative_path ): bool {
        return $relative_path !== '' && strpos( $relative_path, '/' ) === false;
    }

    private static function is_known_root_core_file( string $relative_path ): bool {
        return self::is_root_level_file( $relative_path )
            && in_array( strtolower( $relative_path ), self::KNOWN_ROOT_CORE_FILES, true );
    }

    private static function is_root_core_integrity_finding( array $row, string $relative_path ): bool {
        if ( ! self::is_root_level_file( $relative_path ) ) {
            return false;
        }

        $data           = self::normalize_row_data( $row );
        $detection_type = sanitize_key( (string) ( $data['detection_type'] ?? '' ) );
        $policy_reason  = sanitize_key( (string) ( $data['policy_reason'] ?? '' ) );

        return in_array( $detection_type, [ 'core_unknown_file', 'core_legacy_file' ], true )
            || in_array( $policy_reason, [ 'unknown_core_system_file', 'legacy_core_system_file' ], true );
    }

    private static function can_edit_user_remediation_target( int $user_id ): bool {
        return Capabilities::can_edit_user_account( $user_id );
    }

    private static function can_delete_user_remediation_target( int $user_id ): bool {
        if ( $user_id <= 0 || $user_id === get_current_user_id() ) {
            return false;
        }

        return Capabilities::can_delete_user_account( $user_id );
    }

    private static function resolve_authorized_content_edit_url( array $data ): string {
        $blog_id = (int) ( $data['blog_id'] ?? 0 );
        if ( is_multisite() && $blog_id > 0 && $blog_id !== (int) get_current_blog_id() ) {
            if ( ! get_site( $blog_id ) ) {
                return '';
            }
            switch_to_blog( $blog_id );
            try {
                return self::resolve_authorized_content_edit_url( $data );
            } finally {
                restore_current_blog();
            }
        }
        $edit_url = trim( (string) ( $data['edit_url'] ?? '' ) );
        if ( $edit_url === '' || ! function_exists( 'current_user_can' ) ) {
            return '';
        }

        $table = sanitize_key( (string) ( $data['table'] ?? '' ) );

        switch ( $table ) {
            case 'posts':
            case 'postmeta':
                $post_id = isset( $data['post_id'] ) ? (int) $data['post_id'] : 0;
                return $post_id > 0 && current_user_can( 'edit_post', $post_id ) ? $edit_url : '';

            case 'comments':
                $comment_id = isset( $data['comment_id'] ) ? (int) $data['comment_id'] : 0;
                return $comment_id > 0 && current_user_can( 'edit_comment', $comment_id ) ? $edit_url : '';

            case 'usermeta':
                $user_id = isset( $data['user_id'] ) ? (int) $data['user_id'] : 0;
                return $user_id > 0 && self::can_edit_user_remediation_target( $user_id ) ? $edit_url : '';

            default:
                return $edit_url;
        }
    }

    private static function apply_authorized_admin_urls( array $row ): array {
        if ( ! isset( $row['data'] ) || ! is_array( $row['data'] ) ) {
            return $row;
        }

        $category = self::normalize_issue_category( (string) ( $row['type'] ?? '' ) );

        if ( $category === 'content' ) {
            $authorized_edit_url = self::resolve_authorized_content_edit_url( $row['data'] );
            if ( $authorized_edit_url !== '' ) {
                $row['data']['edit_url'] = $authorized_edit_url;
            } else {
                unset( $row['data']['edit_url'] );
            }

            return $row;
        }

        if ( $category === 'user' ) {
            $user_id = isset( $row['data']['user_id'] ) ? (int) $row['data']['user_id'] : 0;
            if ( $user_id > 0 && self::can_edit_user_remediation_target( $user_id ) ) {
                $row['data']['edit_url'] = admin_url( "user-edit.php?user_id={$user_id}" );
                $row['data']['password_edit_url'] = admin_url( "user-edit.php?user_id={$user_id}#password" );
            } else {
                unset( $row['data']['edit_url'], $row['data']['password_edit_url'] );
            }
        }

        return $row;
    }

    private static function resolve_component_context_value( string $component_type, string $file_path ): string {
        $relative_path = self::normalize_relative_file_path( $file_path );

        if ( $relative_path === 'wp-config.php' ) {
            return __( 'WordPress Configuration', 'sitefort' );
        }

        if ( in_array( $relative_path, self::get_server_config_relative_files(), true ) ) {
            return __('Server Configuration', 'sitefort');
        }

        switch ( $component_type ) {
            case 'plugin':
                return __('Plugin', 'sitefort');
            case 'theme':
                return __('Theme', 'sitefort');
            case 'core':
                return __( 'WordPress core', 'sitefort' );
            case 'uploads':
                return __('Uploads', 'sitefort');
            default:
                return __('Unknown', 'sitefort');
        }
    }

    private static function resolve_component_asset_name( string $component_type, string $component_slug, array $data = [] ): string {
        static $plugin_name_map = null;
        static $theme_name_map = null;

        $asset_name = trim( (string) ( $data['component_name'] ?? ( $data['asset_name'] ?? '' ) ) );
        if ( $asset_name !== '' ) {
            return $asset_name;
        }

        $component_slug = sanitize_key( $component_slug );
        if ( $component_type === 'core' ) {
            return 'WordPress Core';
        }

        if ( $component_type === 'plugin' && $component_slug !== '' ) {
            if ( $plugin_name_map === null ) {
                $plugin_name_map = [];
                if ( ! function_exists( 'get_plugins' ) && defined( 'ABSPATH' ) ) {
                    require_once ABSPATH . 'wp-admin/includes/plugin.php';
                }
                if ( function_exists( 'get_plugins' ) ) {
                    foreach ( get_plugins() as $plugin_file => $plugin_data ) {
                        $slug = dirname( (string) $plugin_file );
                        if ( $slug === '.' || $slug === '' ) {
                            $slug = basename( (string) $plugin_file, '.php' );
                        }
                        if ( ! isset( $plugin_name_map[ $slug ] ) && ! empty( $plugin_data['Name'] ) ) {
                            $plugin_name_map[ $slug ] = (string) $plugin_data['Name'];
                        }
                    }
                }
            }
            if ( isset( $plugin_name_map[ $component_slug ] ) ) {
                return $plugin_name_map[ $component_slug ];
            }
        }

        if ( $component_type === 'theme' && $component_slug !== '' ) {
            if ( $theme_name_map === null ) {
                $theme_name_map = [];
                if ( function_exists( 'wp_get_themes' ) ) {
                    foreach ( wp_get_themes() as $theme_slug => $theme_obj ) {
                        if ( $theme_obj instanceof \WP_Theme ) {
                            $theme_name = trim( (string) $theme_obj->get( 'Name' ) );
                            if ( $theme_name !== '' ) {
                                $theme_name_map[ (string) $theme_slug ] = $theme_name;
                            }
                        }
                    }
                }
            }
            if ( isset( $theme_name_map[ $component_slug ] ) ) {
                return $theme_name_map[ $component_slug ];
            }
        }

        return '';
    }

    private static function build_integrity_display_description( string $component_type, string $asset_name, string $version, string $fallback_description ): string {
        $version_clause = $version !== '' ? sprintf( /* translators: %s: installed component version. */ __(' for the installed version (%s)', 'sitefort'), $version ) : '';

        if ( $component_type === 'plugin' ) {
            $subject = $asset_name !== '' ? sprintf( /* translators: %s: plugin name. */ __('the verified %s plugin files', 'sitefort'), $asset_name ) : __('the verified plugin files', 'sitefort');
            return sprintf(
                /* translators: 1: reference file description, 2: optional installed-version clause, including its leading space. */ __('This file does not match %1$s%2$s. It may have been customized, changed by an incomplete update, or modified without authorization. Review the change and compare the file with a verified copy before marking it safe.', 'sitefort'),
                $subject,
                $version_clause
            );
        }

        if ( $component_type === 'theme' ) {
            $subject = $asset_name !== '' ? sprintf( /* translators: %s: theme name. */ __('the verified %s theme files', 'sitefort'), $asset_name ) : __('the verified theme files', 'sitefort');
            return sprintf(
                /* translators: 1: reference file description, 2: optional installed-version clause, including its leading space. */ __('This file does not match %1$s%2$s. It may have been customized, changed by an incomplete update, or modified without authorization. Review the change and compare the file with a verified copy before marking it safe.', 'sitefort'),
                $subject,
                $version_clause
            );
        }

        if ( $component_type === 'core' ) {
            return sprintf(
                /* translators: %s: optional installed-version clause, including its leading space. */ __('This file does not match the official WordPress core files%s. Review the change and compare the file with a verified core file before marking it safe.', 'sitefort'),
                $version_clause
            );
        }

        return $fallback_description;
    }

    private static function is_checksum_mismatch_integrity_issue( array $row, array $data ): bool {
        $detection_type = sanitize_key( (string) ( $data['detection_type'] ?? '' ) );
        if ( $detection_type === 'checksum_mismatch' ) {
            return true;
        }

        if ( in_array( $detection_type, [ 'core_unknown_file', 'core_legacy_file', 'plugin_orphaned_file' ], true ) ) {
            return false;
        }

        $policy_reason = sanitize_key( (string) ( $data['policy_reason'] ?? '' ) );
        if ( in_array( $policy_reason, [ 'unknown_core_system_file', 'legacy_core_system_file', 'unknown_plugin_file' ], true ) ) {
            return false;
        }

        $status = sanitize_key( (string) ( $row['status'] ?? '' ) );
        if ( in_array( $status, [ 'unknown', 'missing' ], true ) ) {
            return false;
        }

        $hash_status = sanitize_key( (string) ( $data['hash_status'] ?? $data['hash_verdict'] ?? '' ) );
        if ( $hash_status === 'modified' ) {
            return true;
        }
        // Text matching is compatibility for old findings lacking structured metadata.
        // Localized titles/descriptions must not override a modern detection verdict.
        if ( $detection_type !== '' || $policy_reason !== '' || $hash_status !== '' ) {
            return false;
        }

        $description = strtolower( trim( (string) ( $row['details'] ?? $data['description'] ?? '' ) ) );
        if ( $description !== '' && str_contains( $description, 'intel integrity baseline' ) ) {
            return true;
        }

        $title = strtolower( trim( (string) ( $row['title'] ?? $data['title'] ?? '' ) ) );
        if ( str_starts_with( $title, 'modified ' ) && str_contains( $title, ' file detected' ) ) {
            return true;
        }

        $message = strtolower( trim( (string) ( $row['message'] ?? '' ) ) );
        return str_contains( $message, 'file modified:' );
    }

    private static function allowsRepair(): bool {
        if ( ! class_exists( '\SiteFort\Modules\Cloud\Service\Entitlements' ) ) {
            $path = dirname( dirname( __DIR__ ) ) . '/Cloud/Service/Entitlements.php';
            if ( file_exists( $path ) ) {
                require_once $path;
            }
        }

        return class_exists( '\SiteFort\Modules\Cloud\Service\Entitlements' )
            && \SiteFort\Modules\Cloud\Service\Entitlements::allowsRepair();
    }

    private static function is_core_integrity_delete_candidate( string $category, string $component_type, string $status, string $detection_type, string $policy_reason ): bool {
        if ( $category !== 'integrity' || $component_type !== 'core' ) {
            return false;
        }

        if ( $status === 'unknown' ) {
            return true;
        }

        if ( in_array( $detection_type, [ 'core_unknown_file', 'core_legacy_file' ], true ) ) {
            return true;
        }

        return in_array( $policy_reason, [ 'unknown_core_system_file', 'legacy_core_system_file' ], true );
    }

    private static function is_plugin_integrity_delete_candidate( string $category, string $component_type, string $detection_type, string $policy_reason ): bool {
        if ( $category !== 'integrity' || $component_type !== 'plugin' ) {
            return false;
        }

        if ( $detection_type === 'plugin_orphaned_file' ) {
            return true;
        }

        return $policy_reason === 'unknown_plugin_file';
    }

    private static function is_nonbaseline_integrity_file( string $category, string $component_type, string $status, string $detection_type, string $policy_reason ): bool {
        return self::is_core_integrity_delete_candidate( $category, $component_type, $status, $detection_type, $policy_reason )
            || self::is_plugin_integrity_delete_candidate( $category, $component_type, $detection_type, $policy_reason );
    }

    /**
     * Malware delete requires quarantine only when delete is the fallback for a
     * core-owned file whose clean baseline could not be resolved by IntelEngine.
     *
     * @param array $row Issue row.
     * @return bool
     */
    public static function requires_delete_quarantine( array $row ): bool {
        $data = self::normalize_row_data( $row );
        $row['data'] = $data;

        if ( self::normalize_issue_category( (string) ( $row['type'] ?? '' ) ) !== 'malware' ) {
            return false;
        }

        if ( array_key_exists( 'repair_available', $data ) && wp_validate_boolean( $data['repair_available'] ) ) {
            return false;
        }

        $file_path = (string) ( $row['file'] ?? $row['file_path'] ?? '' );
        if ( $file_path === '' || self::get_file_protection_tier( $file_path ) !== null ) {
            return false;
        }

        if ( self::infer_component_type( $row ) !== 'core' ) {
            return false;
        }

        return self::has_unresolved_core_baseline( $data );
    }

    private static function has_unresolved_core_baseline( array $data ): bool {
        $hash_status = sanitize_key( (string) ( $data['hash_status'] ?? $data['hash_verdict'] ?? $data['hash_check_status'] ?? '' ) );
        if ( in_array( $hash_status, [ 'unknown', 'safe_stale', 'unindexed', 'not_indexed', 'missing_baseline', 'unresolved' ], true ) ) {
            return true;
        }

        $baseline_status = sanitize_key( (string) ( $data['baseline_status'] ?? $data['core_baseline_status'] ?? '' ) );
        if ( in_array( $baseline_status, [ 'unknown', 'unindexed', 'not_indexed', 'missing', 'unresolved' ], true ) ) {
            return true;
        }

        $detection_type = sanitize_key( (string) ( $data['detection_type'] ?? '' ) );
        if ( in_array( $detection_type, [ 'core_unknown_file', 'deep_scan_unknown_core', 'unknown_core_malware' ], true ) ) {
            return true;
        }

        $policy_reason = sanitize_key( (string) ( $data['policy_reason'] ?? '' ) );
        if ( in_array( $policy_reason, [ 'unknown_core_system_file', 'core_version_unindexed', 'unindexed_core_version', 'missing_core_baseline' ], true ) ) {
            return true;
        }

        $core_origin = sanitize_key( (string) ( $data['core_origin'] ?? $data['origin'] ?? '' ) );
        return $core_origin === 'unknown';
    }

    public static function allows_delete_action( array $row ): bool {
        $data = self::normalize_row_data( $row );
        $row['data'] = $data;

        $issue_type = sanitize_key( (string) ( $row['type'] ?? '' ) );
        $category = self::normalize_issue_category( (string) ( $row['type'] ?? '' ) );
        $component_type = self::infer_component_type( $row );
        $file_path = (string) ( $row['file'] ?? $row['file_path'] ?? '' );
        $status = sanitize_key( (string) ( $row['status'] ?? '' ) );
        $detection_type = sanitize_key( (string) ( $data['detection_type'] ?? '' ) );
        $policy_reason = sanitize_key( (string) ( $data['policy_reason'] ?? '' ) );

        if ( $file_path === '' ) {
            return false;
        }

        // Size alone is not evidence that a file is malicious. Oversized core,
        // plugin, theme, and upload files all require manual verification rather
        // than a destructive action on the scanner card.
        if ( $issue_type === IssueType::SKIPPED && ( $status === 'too_large' || ( $data['reason'] ?? '' ) === 'file_too_large' ) ) {
            return false;
        }

        if ( $issue_type === IssueType::FAKE_IMAGE || $detection_type === 'image_type_mismatch' ) {
            return $component_type !== 'core';
        }

        if ( $category === 'malware' ) {
            if ( array_key_exists( 'repair_available', $data ) && wp_validate_boolean( $data['repair_available'] ) ) {
                return false;
            }

            return true;
        }

        if ( $category === 'integrity' ) {
            return self::is_nonbaseline_integrity_file( $category, $component_type, $status, $detection_type, $policy_reason );
        }

        return $component_type !== 'core'
            || self::is_core_integrity_delete_candidate( $category, $component_type, $status, $detection_type, $policy_reason );
    }

    /**
     * Convert an internal issue status to a user-facing subtitle when appropriate.
     *
     * Workflow states like "open" and "resolved" describe repository state, not
     * the finding itself, so they should never leak into the card header.
     */
    private static function resolve_status_subtitle( string $status ): string {
        $normalized = sanitize_key( trim( $status ) );
        if ( $normalized === '' || in_array( $normalized, [ 'open', 'resolved' ], true ) ) {
            return '';
        }

        $labels = [
            'unreadable'    => __('Unreadable', 'sitefort'),
            'missing'       => __('Missing', 'sitefort'),
            'unknown'       => __('Unknown', 'sitefort'),
            'failed'        => __('Scan Failed', 'sitefort'),
            'too_large'     => __('File Too Large', 'sitefort'),
            'scan_timeout'  => __('Scan Timed Out', 'sitefort'),
        ];

        return $labels[ $normalized ] ?? '';
    }

    private static function resolve_fake_image_validation_label( array $data ): string {
        $reason = sanitize_key( (string) ( $data['validation_reason'] ?? '' ) );
        switch ( $reason ) {
            case 'non_image_payload':
                return __( 'Non-image content detected (PHP/HTML/text)', 'sitefort' );
            case 'non_image_mime':
                return __('File detected as executable or text content', 'sitefort');
            case 'embedded_code_payload':
                return __('Executable or HTML content detected inside the image', 'sitefort');
            case 'extension_magic_mismatch':
                return __('File extension does not match file signature', 'sitefort');
            case 'extension_parser_mismatch':
                return __('File extension does not match parsed image format', 'sitefort');
            case 'extension_mime_mismatch':
                return __('File extension does not match detected content type', 'sitefort');
            case 'missing_image_magic':
                return __('Image header not found', 'sitefort');
            case 'image_parser_failed':
                return __('Image could not be parsed', 'sitefort');
            case 'missing_svg_root':
                return 'SVG root element not found';
            case 'svg_active_content':
                return 'SVG contains active content (script/event handlers)';
            case 'unreadable_image':
                return __('File could not be read', 'sitefort');
            case 'empty_image':
                return __('File is empty', 'sitefort');
            default:
                break;
        }

        $expected = sanitize_key( (string) ( $data['expected_extension'] ?? '' ) );
        $detected = sanitize_key( (string) ( $data['detected_type'] ?? '' ) );
        if ( $expected !== '' && $detected !== '' ) {
            return sprintf( /* translators: 1: expected file extension, 2: detected file type. */ __('Expected %1$s, found %2$s', 'sitefort'), strtoupper( $expected ), strtoupper( $detected ) );
        }

        return __('Image content validation failed', 'sitefort');
    }

    private static function supports_reference_diff( array $row, array $data, string $category, string $component_type ): bool {
        if ( $category === 'integrity' ) {
            return self::is_checksum_mismatch_integrity_issue( $row, $data );
        }

        if ( $category !== 'malware' ) {
            return false;
        }

        if ( ! in_array( $component_type, [ 'core', 'plugin', 'theme' ], true ) ) {
            return false;
        }

        $expected_hash = trim( (string) ( $data['expected_hash'] ?? '' ) );
        if ( $expected_hash !== '' ) {
            return true;
        }

        if ( array_key_exists( 'repair_available', $data ) && wp_validate_boolean( $data['repair_available'] ) ) {
            return true;
        }

        $hash_status = sanitize_key( (string) ( $data['hash_status'] ?? $data['hash_verdict'] ?? '' ) );
        return $hash_status === 'modified';
    }

    /**
     * Full enrichment pipeline: JSON decode, field normalization, display contract, action policy.
     * Drop-in replacement for IssueRepository::enrichIssue().
     *
     * @param array $row Raw DB row
     * @return array Enriched issue
     */
    public static function enrich( array $row ): array {
        static $plugin_name_map = null;
        static $theme_name_map = null;

        if ( ! empty( $row['data'] ) ) {
            $row['data'] = json_decode( $row['data'], true );
        }
        if ( ! isset( $row['data'] ) || ! is_array( $row['data'] ) ) {
            $row['data'] = [];
        }

        if ( isset( $row['type'] ) && 'content' === $row['type'] ) {
            $signature_id = trim( (string) ( $row['data']['signature_id'] ?? '' ) );
            if ( $signature_id !== '' ) {
                static $content_descriptions = null;
                if ( null === $content_descriptions ) {
                    // Local copy only: rendering findings must never call Intel.
                    $content_descriptions = [];
                    $feed = IntelFeedStore::peek( IntelFeedStore::DB_PATTERNS );
                    foreach ( $feed['data'] ?? [] as $signature ) {
                        $description = trim( (string) ( $signature['description'] ?? '' ) );
                        if ( $description === '' ) {
                            continue;
                        }
                        // Older findings store the name-based id; newer ones the stable id.
                        foreach ( [ 'stable_id', 'id' ] as $key ) {
                            $id = trim( (string) ( $signature[ $key ] ?? '' ) );
                            if ( $id !== '' ) {
                                $content_descriptions[ $id ] = $description;
                            }
                        }
                    }
                }
                if ( isset( $content_descriptions[ $signature_id ] ) ) {
                    $row['data']['signature_desc'] = $content_descriptions[ $signature_id ];
                }
            }
            if ( ! empty( $row['data']['signature_desc'] ) ) {
                $row['details'] = (string) $row['data']['signature_desc'];
            }
        }

        $row = self::apply_authorized_admin_urls( $row );

        $row['hash'] = $row['issue_hash'];
        $row['file'] = $row['file_path'];
        $row['id']   = $row['issue_hash']; // Use hash as ID for frontend
        $row['is_ignored'] = (bool) $row['is_ignored'];

        // Restore Slug from Data (if persisted)
        if ( isset( $row['data']['slug'] ) ) {
            $row['slug'] = $row['data']['slug'];
        }

        // Enrich vulnerability display name for current and legacy rows.
        // Prevents slug-only titles in UI when older records did not persist asset names.
        if ( isset( $row['type'] ) && 'vulnerability' === $row['type'] ) {
            $component_type = sanitize_key( (string) ( $row['data']['component_type'] ?? 'plugin' ) );
            $asset_slug = sanitize_key( (string) ( $row['data']['slug'] ?? ( $row['slug'] ?? '' ) ) );
            $asset_name = trim( (string) ( $row['data']['component_name'] ?? ( $row['data']['asset_name'] ?? '' ) ) );

            if ( $asset_name === '' ) {
                if ( 'plugin' === $component_type && $asset_slug !== '' ) {
                    if ( $plugin_name_map === null ) {
                        $plugin_name_map = [];
                        if ( ! function_exists( 'get_plugins' ) && defined( 'ABSPATH' ) ) {
                            require_once ABSPATH . 'wp-admin/includes/plugin.php';
                        }
                        if ( function_exists( 'get_plugins' ) ) {
                            $installed_plugins = get_plugins();
                            foreach ( $installed_plugins as $plugin_file => $plugin_data ) {
                                $slug = dirname( $plugin_file );
                                if ( $slug === '.' || $slug === '' ) {
                                    $slug = basename( $plugin_file, '.php' );
                                }
                                if ( ! isset( $plugin_name_map[ $slug ] ) && ! empty( $plugin_data['Name'] ) ) {
                                    $plugin_name_map[ $slug ] = (string) $plugin_data['Name'];
                                }
                            }
                        }
                    }
                    if ( isset( $plugin_name_map[ $asset_slug ] ) ) {
                        $asset_name = $plugin_name_map[ $asset_slug ];
                    }
                } elseif ( 'theme' === $component_type && $asset_slug !== '' ) {
                    if ( $theme_name_map === null ) {
                        $theme_name_map = [];
                        if ( function_exists( 'wp_get_themes' ) ) {
                            $themes = wp_get_themes();
                            foreach ( $themes as $theme_slug => $theme_obj ) {
                                if ( $theme_obj instanceof \WP_Theme ) {
                                    $theme_name = trim( (string) $theme_obj->get( 'Name' ) );
                                    if ( $theme_name !== '' ) {
                                        $theme_name_map[ (string) $theme_slug ] = $theme_name;
                                    }
                                }
                            }
                        }
                    }
                    if ( isset( $theme_name_map[ $asset_slug ] ) ) {
                        $asset_name = $theme_name_map[ $asset_slug ];
                    }
                } elseif ( 'core' === $component_type ) {
                    $asset_name = 'WordPress Core';
                }
            }

            if ( $asset_name !== '' ) {
                $row['data']['component_name'] = $asset_name;
                $row['data']['asset_name'] = $asset_name;
            }
        }

        // Restore can_update (frontend requirement)
        if ( isset( $row['data']['can_update'] ) ) {
            $row['can_update'] = (bool) $row['data']['can_update'];
        }

        // Malware findings are treated as critical across all detection paths.
        if ( isset( $row['type'] ) && 'malware' === $row['type'] ) {
            $row['severity'] = 'critical';
            $malware_payload = $row['data'];
            if ( empty( $malware_payload['threat_type'] ) && ! empty( $row['threat_type'] ) ) {
                $malware_payload['threat_type'] = (string) $row['threat_type'];
            }
            if ( empty( $malware_payload['threat_type'] ) && ! empty( $row['title'] ) && stripos( (string) $row['title'], 'Malware Detected:' ) === 0 ) {
                $malware_payload['threat_type'] = trim( substr( (string) $row['title'], strlen( 'Malware Detected:' ) ) );
            }
            $normalized_threat = MalwareFindingFormatter::resolveThreatValue( $malware_payload );
            $normalized_description = MalwareFindingFormatter::buildDescription(
                $malware_payload,
                (string) ( $row['file_path'] ?? '' )
            );
            $row['threat_type'] = $normalized_threat;
            $row['data']['threat_type'] = $normalized_threat;
            $row['data']['description'] = $normalized_description;
            $row['data']['threat_description'] = $normalized_description;
            $row['data']['summary'] = $normalized_description;
            $row['details'] = $normalized_description;
            $row['description'] = $normalized_description;
        }

        if ( empty( $row['threat_type'] ) && isset( $row['data']['threat_type'] ) ) {
            $row['threat_type'] = $row['data']['threat_type'];
        }

        if ( empty( $row['details'] ) && isset( $row['data']['description'] ) && is_string( $row['data']['description'] ) ) {
            $row['details'] = $row['data']['description'];
        }

        if ( empty( $row['match'] ) && isset( $row['data']['match'] ) && is_string( $row['data']['match'] ) ) {
            $row['match'] = $row['data']['match'];
        }

        if ( empty( $row['match'] ) && isset( $row['data']['match_snippet'] ) && is_string( $row['data']['match_snippet'] ) ) {
            $row['match'] = $row['data']['match_snippet'];
        }

        // Restore Vulnerability Metadata (Flatten from data to root)
        $meta_fields = [ 'title', 'version', 'vnv', 'cve', 'cvss', 'fixed_in', 'affected_versions', 'description' ];
        foreach ( $meta_fields as $field ) {
            if ( isset( $row['data'][ $field ] ) ) {
                $row[ $field ] = $row['data'][ $field ];
            }
        }

        if ( empty( $row['title'] ) && ! empty( $row['message'] ) ) {
            $row['title'] = $row['message'];
        }

        if ( empty( $row['name'] ) && ! empty( $row['title'] ) ) {
            $row['name'] = $row['title'];
        }

        try {
            $typeEnum = IssueType::tryFrom( $row['type'] ) ?? IssueType::UNKNOWN;

            $row['meta'] = [
                'layout' => $typeEnum->getLayout(),
                'label'  => $typeEnum->label(),
            ];
        } catch ( \Throwable $e ) {
            $row['meta'] = [
                'layout' => 'generic_card',
                'label'  => __( 'Unknown Issue', 'sitefort' ),
            ];
        }

        // Backend-issued UI contract (source of truth for card copy/actions).
        $row['display'] = self::build_display_contract( $row );
        $row['action_policy'] = self::build_action_policy( $row );

        return $row;
    }

    /**
     * Build backend-provided display DTO for scanner UI.
     *
     * @param array $row
     * @return array
     */
    public static function build_display_contract( array $row ): array {
        $data = ( isset( $row['data'] ) && is_array( $row['data'] ) ) ? $row['data'] : [];
        $category = self::normalize_issue_category( (string) ( $row['type'] ?? '' ) );
        $component_type = self::infer_component_type( $row );
        $component_slug = self::infer_component_slug( $row, $component_type );
        $asset_name = self::resolve_component_asset_name( $component_type, $component_slug, $data );
        $file_path = (string) ( $row['file'] ?? $row['file_path'] ?? '' );
        $relative_path = self::normalize_relative_file_path( $file_path );
        $protection_tier = self::get_file_protection_tier( $file_path );
        $severity = sanitize_key( (string) ( $row['severity'] ?? '' ) );
        if ( ! in_array( $severity, [ 'critical', 'high', 'medium', 'low' ], true ) ) {
            $severity = 'unknown';
        }

        $title = trim( (string) ( $row['title'] ?? $row['message'] ?? '' ) );
        $subtitle = '';
        $description = trim( (string) ( $row['details'] ?? $row['message'] ?? '' ) );
        if ( $description === '' ) {
            $description = __( 'Review this finding and confirm whether remediation is required.', 'sitefort' );
        }

        $location_label = __( 'File Path', 'sitefort' );
        $location_value = $file_path !== '' ? $file_path : ( $component_slug !== '' ? $component_slug : __('System Location', 'sitefort') );
        $location_type = 'path';
        $location_href = '';

        $context_label = __( 'Component', 'sitefort' );
        $context_value = self::resolve_component_context_value( $component_type, $file_path );
		$external_domain_subject = [];
		$external_presentation = null;
		$site_presentation = null;

        switch ( $category ) {
            case 'malware':
                $title = $relative_path === 'wp-config.php'
                    ? __('Malware Detected in WordPress Configuration', 'sitefort')
                    : __('Malicious File Detected', 'sitefort');
                $subtitle = MalwareFindingFormatter::formatThreatLabel( (string) ( $row['threat_type'] ?? '' ) );
                if ( $protection_tier === 'locked' ) {
                    $manual_remediation_note = __('This finding affects wp-config.php, which stores database credentials, salts, and other security-sensitive settings. SiteFort does not allow in-app viewing, automated repair, or deletion of this protected file. Restore a verified clean backup or remediate it through the hosting file manager, SFTP, or SSH, then rerun the scan to confirm integrity.', 'sitefort');
                    $description = $description !== ''
                        ? rtrim( $description, ". \t\n\r\0\x0B" ) . '. ' . $manual_remediation_note
                        : $manual_remediation_note;
                }
                break;

            case 'vulnerability':
                $component_name = trim( (string) ( $data['component_name'] ?? $data['asset_name'] ?? $row['name'] ?? $component_slug ) );
                $installed_version = trim( (string) ( $row['version'] ?? '' ) );
                if ( $component_type === 'theme' ) {
                    $title = $component_name !== ''
                        ? sprintf( /* translators: %s: theme name. */ __('Vulnerable Theme Detected: %s', 'sitefort'), $component_name )
                        : __('Vulnerable Theme Detected', 'sitefort');
                } elseif ( $component_type === 'core' ) {
                    $title = __( 'WordPress Core Vulnerability Detected', 'sitefort' );
                } else {
                    $title = $component_name !== ''
                        ? sprintf( /* translators: %s: plugin name. */ __('Vulnerable Plugin Detected: %s', 'sitefort'), $component_name )
                        : __('Vulnerable Plugin Detected', 'sitefort');
                }
                $subtitle = $installed_version !== '' ? sprintf( /* translators: %s: installed component version. */ __('Installed %s', 'sitefort'), $installed_version ) : '';
                $context_label = __( 'Installed Version', 'sitefort' );
                $context_value = $installed_version !== '' ? $installed_version : __('Unknown', 'sitefort');
                break;

            case 'sensitive_data':
                $title = trim( (string) ( $row['message'] ?? __('Sensitive Data Exposure', 'sitefort') ) );
                if ( strpos( $title, 'Exposed Site Archive: ' ) === 0 ) {
                    $title = sprintf( /* translators: %s: archive filename. */ __( 'Exposed Site Archive: %s', 'sitefort' ), substr( $title, strlen( 'Exposed Site Archive: ' ) ) );
                }
                $subtitle = trim( (string) ( $data['exposure_value'] ?? __('Sensitive Data Exposure', 'sitefort') ) );
                $location_label = __( 'Exposed File', 'sitefort' );
                $context_label = trim( (string) ( $data['exposure_label'] ?? __('Exposure Type', 'sitefort') ) );
                $context_value = trim( (string) ( $data['exposure_value'] ?? __('Publicly Accessible File', 'sitefort') ) );
                break;

            case 'blocklist':
                $title = trim( (string) ( $data['title'] ?? $row['message'] ?? __('Reputation Issue Detected', 'sitefort') ) );
				if ( ( $data['subtype'] ?? '' ) === 'database_external_domain' ) {
					$external_presentation = ExternalDestinationPresenter::present( $data );
					$title = $external_presentation['title'];
					$description = $external_presentation['description'];
					$external_domain_subject = self::build_external_domain_subject( $data );
					$subtitle = (string) ( $external_domain_subject['subtitle'] ?? '' );
					$location_label = (string) ( $external_domain_subject['label'] ?? __('Affected Item', 'sitefort') );
					$location_value = (string) ( $external_domain_subject['value'] ?? '' );
					$location_type = (string) ( $external_domain_subject['type'] ?? 'text' );
					$location_href = (string) ( $external_domain_subject['href'] ?? '' );
					$context_label = '';
					$context_value = '';
					break;
				}
                if ( isset( $data['ip'] ) || isset( $data['listed_on'] ) ) {
                    $site_presentation = SiteReputationPresenter::ip( $data );
                } elseif ( isset( $data['domain'] ) ) {
                    $site_presentation = SiteReputationPresenter::domain( $data );
                }
                if ( $site_presentation !== null ) {
                    $title = $site_presentation['title'];
                    $description = $site_presentation['description'];
                    $subtitle = $site_presentation['subject'];
                    $location_label = __( 'Listed By', 'sitefort' );
                    $location_value = $site_presentation['sources'] !== '' ? $site_presentation['sources'] : __( 'Security Vendors', 'sitefort' );
                    $location_type = 'text';
                    $context_label = '';
                    $context_value = '';
                } else {
                    $subtitle = $file_path !== '' ? $file_path : __('Reputation Check', 'sitefort');
                    $context_label = __( 'Source', 'sitefort' );
                    $context_value = $subtitle;
                }
                break;

            case 'user':
                $user_login = trim( (string) ( $data['user_login'] ?? $location_value ) );
                $reason = self::resolve_user_reason( $row );
                if ( $reason === 'weak_password' ) {
                    $title = __( 'Weak Password Detected', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'The password for this account matches a known weak or commonly breached pattern. This materially increases the risk of unauthorized access.', 'sitefort' );
                } elseif ( $reason === 'hidden_privileged_user' ) {
                    $title = __( 'Privileged Account Hidden from User Listings', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'This account has privileged access but does not appear in one or more standard WordPress user listings. Confirm whether the account is expected and review recent account activity.', 'sitefort' );
                } elseif ( $reason === 'shadow_manage_capability' ) {
                    $title = __( 'Admin Access Without Administrator Role', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'This account has administrative capabilities without the standard Administrator role. Review the assigned capabilities and confirm whether the configuration is intentional.', 'sitefort' );
                } elseif ( $reason === 'inconsistent_privileged_user_level' ) {
                    $title = __( 'Administrator Permission Data Mismatch', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'This account\'s permission data does not match the values WordPress normally creates. Review the account and confirm whether the permissions were changed intentionally.', 'sitefort' );
                } elseif ( $reason === 'privileged_creation_event_anomaly' ) {
                    $title = __( 'Unexpected Administrator Privilege Change', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'Administrator privileges were granted without a corresponding signed-in administrator action. Review the account and recent activity to confirm whether the change was expected.', 'sitefort' );
                } elseif ( $reason === 'malformed_privileged_capability_meta' ) {
                    $title = __( 'Unexpected Administrator Permission Data', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'The stored permission data grants administrator access but does not match the standard WordPress format. This can result from direct database changes, custom code, or corrupted data.', 'sitefort' );
                } elseif ( $reason === 'ghost_users' ) {
                    $title = __( 'User Account Count Mismatch', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'The number of accounts shown on the WordPress Users screen does not match the number stored in the database. Review the account records and confirm whether the difference is expected before making changes.', 'sitefort' );
                } elseif ( $reason === 'scan_timeout' ) {
                    $title = __( 'User Audit Incomplete', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'The user audit did not finish within the server execution window. Increase PHP max_execution_time at the hosting level, then run the scan again.', 'sitefort' );
                } elseif ( in_array( $reason, [ 'privileged_account_scan_failed', 'user_intelligence_sync_failed', 'password_dictionary_sync_failed', 'scan_failed' ], true ) ) {
                    $title = __( 'User Audit Failed', 'sitefort' );
                    $subtitle = '';
                    if ( $description === '' || $description === (string) ( $row['message'] ?? '' ) ) {
                        $description = __( 'The user audit stopped before all account checks completed. Rerun the scan once the underlying service issue is resolved.', 'sitefort' );
                    }
                } elseif ( $reason === 'pattern_and_meta' ) {
                    $title = __( 'Suspicious Administrator Account', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'This administrator account uses a username pattern associated with suspicious or automated account creation, and the account profile does not match a standard WordPress account setup.', 'sitefort' );
                } elseif ( $reason === 'missing_meta' ) {
                    $title = __( 'Suspicious User Account', 'sitefort' );
                    $subtitle = '';
                    $description = __( 'This account profile does not match a standard WordPress account setup and may have been created outside the normal WordPress flow.', 'sitefort' );
                } elseif ( $reason === 'pattern_match' ) {
                    $is_admin_account = in_array( 'administrator', (array) ( $data['roles'] ?? [] ), true );
                    $title = $is_admin_account ? __('Suspicious Administrator Username', 'sitefort') : __('Suspicious Username', 'sitefort');
                    $subtitle = '';
                    $description = $is_admin_account
                        ? __('An administrator account is using a username pattern associated with suspicious or automated account creation. Confirm that the account is expected and remove it if it is not.', 'sitefort')
                        : __('This username matches patterns associated with suspicious or automated account creation.', 'sitefort');
                } else {
                    $title = __( 'Account Requires Review', 'sitefort' );
                    $subtitle = '';
                    if ( $description === '' || $description === (string) ( $row['message'] ?? '' ) ) {
                        $description = __( 'This account has security-relevant profile or permission anomalies.', 'sitefort' );
                    }
                }
                if ( $title === '' ) {
                    $title = __( 'Account Requires Review', 'sitefort' );
                }
                $location_label = __( 'Username', 'sitefort' );
                $location_value = $user_login !== '' ? $user_login : __('Unknown User', 'sitefort');
                $context_label = __( 'Review Trigger', 'sitefort' );
                switch ( $reason ) {
                    case 'weak_password':
                        $context_value = __('Weak Password Match', 'sitefort');
                        break;
                    case 'pattern_and_meta':
                        $context_value = __('Suspicious Pattern + Metadata Anomaly', 'sitefort');
                        break;
                    case 'missing_meta':
                        $context_label = __( 'Review Trigger', 'sitefort' );
                        $context_value = __('Account profile may have been created outside the normal WordPress flow', 'sitefort');
                        break;
                    case 'pattern_match':
                        $context_value = __('Suspicious Username Pattern', 'sitefort');
                        break;
                    case 'hidden_privileged_user':
                        $context_value = __('Privileged Account Hidden from User Listings', 'sitefort');
                        break;
                    case 'shadow_manage_capability':
                        $context_value = __('Elevated Privileges Outside Admin Role', 'sitefort');
                        break;
                    case 'inconsistent_privileged_user_level':
                        $context_value = __('Administrator Permission Data Mismatch', 'sitefort');
                        break;
                    case 'privileged_creation_event_anomaly':
                        $context_label = __( 'Review Trigger', 'sitefort' );
                        $context_value = __('Administrator privileges were granted without a signed-in administrator action', 'sitefort');
                        break;
                    case 'malformed_privileged_capability_meta':
                        $context_value = __('Unexpected Administrator Permission Data', 'sitefort');
                        break;
                    case 'ghost_users':
                        $context_value = __('Account Count Does Not Match Database', 'sitefort');
                        break;
                    case 'scan_timeout':
                        $context_value = __('User Audit Incomplete', 'sitefort');
                        break;
                    case 'privileged_account_scan_failed':
                    case 'user_intelligence_sync_failed':
                    case 'password_dictionary_sync_failed':
                    case 'scan_failed':
                        $context_value = __('User Audit Failed', 'sitefort');
                        break;
                    default:
                        $context_value = __('Account Security Anomaly', 'sitefort');
                        break;
                }
                if ( in_array( $reason, [ 'scan_timeout', 'privileged_account_scan_failed', 'user_intelligence_sync_failed', 'password_dictionary_sync_failed', 'scan_failed' ], true ) ) {
                    $location_label = __( 'Component', 'sitefort' );
                    $location_value = __('User Accounts', 'sitefort');
                }
                if ( $reason === 'ghost_users' ) {
                    $location_label = __( 'Component', 'sitefort' );
                    $location_value = __('User Accounts Database', 'sitefort');
                }
                break;

            case 'skipped':
                $status = sanitize_key( (string) ( $row['status'] ?? '' ) );
                $reason = sanitize_key( (string) ( $data['reason'] ?? '' ) );
                $component = sanitize_key( (string) ( $data['component'] ?? '' ) );
                if ( ( $status === 'scan_timeout' || $reason === 'scan_timeout' )
                    && ( $component === 'users' || isset( $data['last_page'] ) || isset( $data['last_user'] ) ) ) {
                    $title = __( 'User Audit Incomplete', 'sitefort' );
                    $subtitle = __( 'Scan timed out before all users were checked', 'sitefort' );
                    $context_label = __( 'Scan Status', 'sitefort' );
                    $context_value = __('User Audit Incomplete', 'sitefort');
                    $location_label = __( 'Component', 'sitefort' );
                    $location_value = __('User Accounts', 'sitefort');
                    if ( $description === '' || $description === (string) ( $row['message'] ?? '' ) ) {
                        $description = __( 'The user audit could not complete within server execution limits. Increase PHP max_execution_time at the hosting level, then rerun the scan.', 'sitefort' );
                    }
                } elseif ( $component === 'users' && $status === 'failed' ) {
                    $title = __( 'User Audit Failed', 'sitefort' );
                    $subtitle = __( 'Account scan did not complete', 'sitefort' );
                    $context_label = __( 'Scan Status', 'sitefort' );
                    $context_value = __('User Audit Failed', 'sitefort');
                    $location_label = __( 'Component', 'sitefort' );
                    $location_value = __('User Accounts', 'sitefort');
                    if ( $description === '' ) {
                        $description = __( 'The user audit failed before all account checks completed. Rerun the scan after the service issue is resolved.', 'sitefort' );
                    }
                } elseif ( $status === 'too_large' ) {
                    $size_label   = trim( (string) ( $data['size_label'] ?? '' ) );
                    $limit_label  = trim( (string) ( $data['limit_label'] ?? '' ) );
                    $hash_checked = wp_validate_boolean( $data['hash_checked'] ?? false );

                    $context_label = __( 'Scan Coverage', 'sitefort' );
                    if ( $hash_checked ) {
                        $title         = __( 'Deep Threat Analysis Skipped', 'sitefort' );
                        $subtitle      = __( 'File exceeds the secure upload limit', 'sitefort' );
                        $context_value = __('Hash check completed · Deep threat analysis not completed', 'sitefort');
                        if ( $size_label !== '' && $limit_label !== '' ) {
                            $description = sprintf( /* translators: 1: formatted file size, 2: formatted size limit. */ __('This file is %1$s and exceeds the %2$s secure upload limit. The hash check completed, but deeper analysis could not be performed. Review the file through the hosting file manager, SFTP, or SSH if it is not expected.', 'sitefort'), $size_label, $limit_label );
                        } else {
                            $description = __( 'This file exceeds the secure upload limit. The hash check completed, but deeper analysis could not be performed. Review the file through the hosting file manager, SFTP, or SSH if it is not expected.', 'sitefort' );
                        }
                    } else {
                        $title         = __( 'File Analysis Skipped', 'sitefort' );
                        $subtitle      = __( 'File exceeds the hash analysis limit', 'sitefort' );
                        $context_value = __('Hash check and deep threat analysis not completed', 'sitefort');
                        if ( $size_label !== '' && $limit_label !== '' ) {
                            $description = sprintf( /* translators: 1: formatted file size, 2: formatted size limit. */ __('This file is %1$s and exceeds the %2$s hash analysis limit. The hash check and deep threat analysis could not be performed. Review the file through the hosting file manager, SFTP, or SSH if it is not expected.', 'sitefort'), $size_label, $limit_label );
                        } else {
                            $description = __( 'This file exceeds the hash analysis limit. The hash check and deep threat analysis could not be performed. Review the file through the hosting file manager, SFTP, or SSH if it is not expected.', 'sitefort' );
                        }
                    }
                } else {
                    if ( $title === '' ) {
                        $title = $file_path !== '' ? __('File Not Scanned', 'sitefort') : __('Scan Item Not Completed', 'sitefort');
                    }
                    switch ( $status ) {
                        case 'unreadable':
                            $subtitle = __( 'File could not be read', 'sitefort' );
                            break;
                        default:
                            $subtitle = __( 'Scan did not complete', 'sitefort' );
                            break;
                    }
                }
                break;

            case 'content':
                $title = trim( (string) ( $row['message'] ?? __('Suspicious Content Detected', 'sitefort') ) );
                $subtitle = trim( (string) ( $data['post_title'] ?? $data['option_name'] ?? '' ) );
                $table = sanitize_key( (string) ( $data['table'] ?? '' ) );
                switch ( $table ) {
                    case 'posts':
                        $location_label = __( 'Post', 'sitefort' );
                        break;
                    case 'comments':
                        $location_label = __( 'Comment', 'sitefort' );
                        break;
                    case 'options':
                        $location_label = __( 'Option', 'sitefort' );
                        break;
                    case 'postmeta':
                        $location_label = __( 'Post Meta', 'sitefort' );
                        break;
                    case 'usermeta':
                        $location_label = __( 'User Meta', 'sitefort' );
                        break;
                    case 'termmeta':
                        $location_label = __( 'Term Meta', 'sitefort' );
                        break;
                    default:
                        $location_label = _x( 'Location', 'Where a scanner finding was detected', 'sitefort' );
                        break;
                }
                $post_url = trim( (string) ( $data['post_url'] ?? '' ) );
                if ( $post_url !== '' ) {
                    $subtitle = $post_url;
                    $location_type = 'url';
                    $location_value = $post_url;
                    $location_href = $post_url;
                }
                if ( $post_url !== '' && in_array( $table, [ 'posts', 'postmeta' ], true ) ) {
                    $context_label = '';
                    $context_value = '';
                } else {
                    $context_label = __( 'Table', 'sitefort' );
                    $context_value = $table !== '' ? ucfirst( $table ) : __('Database', 'sitefort');
                }
                break;

            case 'integrity':
                $status = sanitize_key( (string) ( $row['status'] ?? '' ) );
                $detection_type = sanitize_key( (string) ( $data['detection_type'] ?? '' ) );
                if ( (string) ( $row['type'] ?? '' ) === IssueType::FAKE_IMAGE || $detection_type === 'image_type_mismatch' ) {
                    $title = __( 'Suspicious Image File Detected', 'sitefort' );
                    $subtitle = __( 'Unexpected content in image file', 'sitefort' );
                    $context_label = __( 'Validation Result', 'sitefort' );
                    $context_value = self::resolve_fake_image_validation_label( $data );
                    $description = trim( (string) ( $data['description'] ?? '' ) );
                    if ( $description === '' ) {
                        $description = __( 'This file uses an image extension but contains content that does not match a normal image. This may indicate a disguised executable or hidden payload. If the file is not expected, remove it. If it replaced a legitimate image, restore that image from a trusted source.', 'sitefort' );
                    }
                } elseif ( $detection_type === 'core_legacy_file' ) {
                    $title = __( 'File from an Older WordPress Version', 'sitefort' );
                    $subtitle = __( 'Left behind in a WordPress system directory', 'sitefort' );
                    $description = __( 'This file belongs to an older WordPress release and remains in a WordPress system directory. Remove it only after confirming that the installed version no longer uses it.', 'sitefort' );
                } elseif ( ( $status === 'unknown' && $component_type === 'core' ) || $detection_type === 'core_unknown_file' ) {
                    $title = __( 'Unexpected File in WordPress Core', 'sitefort' );
                    $subtitle = __( 'Not part of the installed WordPress release', 'sitefort' );
                    $installed_version = trim( (string) ( $data['version'] ?? '' ) );
                    if ( $installed_version === '' ) {
                        global $wp_version;
                        $installed_version = trim( (string) ( $wp_version ?? '' ) );
                    }
                    $description = $installed_version !== ''
                        ? sprintf(
                            __('This file is inside a WordPress core directory, but it is not part of the installed WordPress release. It may be left over from an older update, added by another process, or introduced during a compromise. Review the file before removing it or marking the finding as safe.', 'sitefort'),
                            $installed_version
                        )
                        : __('This file is inside a WordPress core directory, but it is not part of the installed WordPress release. It may be left over from an older update, added by another process, or introduced during a compromise. Review the file before removing it or marking the finding as safe.', 'sitefort');
                } elseif ( $status === 'missing' ) {
                    $title = __( 'Core File Missing', 'sitefort' );
                    $subtitle = __( 'WordPress Core file not found', 'sitefort' );
                } elseif ( $title === '' ) {
                    $title = __( 'File Integrity Issue Detected', 'sitefort' );
                }
                if ( self::is_checksum_mismatch_integrity_issue( $row, $data ) ) {
                    $description = self::build_integrity_display_description(
                        $component_type,
                        $asset_name,
                        trim( (string) ( $data['version'] ?? '' ) ),
                        $description
                    );
                }
                break;

            case 'failed':
                $title = __( 'Scan Task Failed', 'sitefort' );
                $subtitle = __( 'A background scan task did not complete', 'sitefort' );
                $context_label = __( 'Scan Status', 'sitefort' );
                $context_value = __('Background Task Failed', 'sitefort');
                $location_label = __( 'Component', 'sitefort' );
                $location_value = __('Scanner', 'sitefort');
                break;

            default:
                if ( $title === '' ) {
                    $title = __( 'Security Issue Detected', 'sitefort' );
                }
                $subtitle = self::resolve_status_subtitle( (string) ( $row['status'] ?? '' ) );
                if ( $subtitle === '' ) {
                    $subtitle = __( 'Review Required', 'sitefort' );
                }
                break;
        }

        if ( $title === '' ) {
            $title = __( 'Security Issue Detected', 'sitefort' );
        }
        if ( $subtitle === '' ) {
            $subtitle = self::resolve_status_subtitle( (string) ( $row['status'] ?? '' ) );
        }

        $created_at = (int) ( $row['created_at'] ?? 0 );
        if ( $created_at <= 0 ) {
            $created_at = 0;
        }
        $last_modified_raw = $data['last_modified'] ?? 0;
        $last_modified = is_numeric( $last_modified_raw ) ? max( 0, (int) $last_modified_raw ) : 0;
		if ( isset( $external_domain_subject['last_modified'] ) ) {
			$last_modified = max( 0, (int) $external_domain_subject['last_modified'] );
		}
        $type_label = trim( (string) ( $row['meta']['label'] ?? '' ) );
        if ( $type_label === '' ) {
            $type_label = ucfirst( $category );
        }

        // Keep the display DTO shape stable for the React frontend. Missing
        // optional data is represented by an empty string, zero, or empty array
        // rather than an omitted key or null value.
        // Locale-independent presentation hints prevent the browser from
        // using translated labels as identifiers. These do not grant actions.
        $location_kind = $location_type === 'url' ? 'url' : ( $location_type === 'path' ? 'file' : 'text' );
        if ( $category === 'user' || ( $category === 'skipped' && ( $data['component'] ?? '' ) === 'users' ) ) $location_kind = 'text';
        if ( $category === 'content' && $location_type !== 'url' ) $location_kind = ( $data['table'] ?? '' ) === 'options' ? 'option' : ( ( $data['table'] ?? '' ) === 'posts' ? 'post' : 'text' );
        $context_kind = '';
        if ( $category === 'blocklist' ) {
            if ( ( $data['subtype'] ?? '' ) === 'database_external_domain' ) {
                if ( ( $data['entity_type'] ?? '' ) === 'option' ) $location_kind = 'option';
            } elseif ( isset( $data['ip'] ) || isset( $data['listed_on'] ) || isset( $data['domain'] ) ) {
                $location_kind = 'listed_by';
                $context_kind = 'blocklists';
            } else {
                $context_kind = 'source';
            }
        }
        $display = [
            'title'       => $title !== '' ? (string) $title : __('Security Issue Detected', 'sitefort'),
            'subtitle'    => (string) $subtitle,
            'description' => $description !== '' ? (string) $description : __('Review this finding and confirm whether remediation is required.', 'sitefort'),
            'location'    => [
                'label' => (string) $location_label,
                'value' => (string) $location_value,
                'type'  => $location_type !== '' ? (string) $location_type : 'text',
                'href'  => (string) $location_href,
            ],
            'context'     => [
                'label' => (string) $context_label,
                'value' => (string) $context_value,
            ],
            'meta'        => [
                'severity'      => (string) $severity,
                'created_at'    => $created_at,
                'last_modified' => $last_modified,
                'type_label'    => (string) $type_label,
                'subject_label' => $external_presentation !== null ? $external_presentation['subject'] : self::resolve_subject_label( $category, $data, $location_type ),
                'location_kind' => $location_kind,
                'context_kind' => $context_kind,
                'context_known' => $component_type !== 'unknown' || $protection_tier !== null,
            ],
        ];

		if ( $category === 'blocklist' ) {
            $display['meta']['destinations'] = [];
            $display['meta']['destinations_label'] = '';
            $display['meta']['domain_count'] = 0;
            $display['meta']['edit_url'] = '';
            $display['meta']['sources'] = [];
			if ( $external_presentation !== null ) {
				$display['meta']['destinations'] = $external_presentation['destinations'];
				$display['meta']['destinations_label'] = $external_presentation['list_label'];
				$display['meta']['domain_count'] = max( count( $external_presentation['destinations'] ), (int) ( $data['domain_count'] ?? 0 ) );
				if ( isset( $external_domain_subject['edit_url'] ) ) {
					$display['meta']['edit_url'] = (string) $external_domain_subject['edit_url'];
				}
            }
            if ( ! empty( $site_presentation['links'] ) ) {
                $display['meta']['sources'] = $site_presentation['links'];
            }
        }

        return $display;
    }

    /**
     * @param string $file_path Absolute or ABSPATH-relative file path.
     * @return string|null 'locked', 'download_first', or null.
     */
    private static function get_file_protection_tier( string $file_path ): ?string {
        $relative = self::normalize_relative_file_path( $file_path );
        if ( $relative === '' ) {
            return null;
        }
        if ( $relative === 'wp-config.php' ) {
            return 'locked';
        }
        if ( in_array( $relative, self::get_server_config_relative_files(), true ) ) {
            return 'download_first';
        }
        return null;
    }

    /**
     * Build backend action policy contract for issue cards.
     *
     * @param array $row
     * @return array
     */
    public static function build_action_policy( array $row ): array {
        $data = self::normalize_row_data( $row );
        $row['data'] = $data;
        $category = self::normalize_issue_category( (string) ( $row['type'] ?? '' ) );
        $component_type = self::infer_component_type( $row );
        $file_path = (string) ( $row['file'] ?? $row['file_path'] ?? '' );
        $status = sanitize_key( (string) ( $row['status'] ?? '' ) );
        $detection_type = sanitize_key( (string) ( $data['detection_type'] ?? '' ) );
        $policy_reason = sanitize_key( (string) ( $data['policy_reason'] ?? '' ) );
        $is_fake_image_issue = (string) ( $row['type'] ?? '' ) === IssueType::FAKE_IMAGE || $detection_type === 'image_type_mismatch';
        $is_nonbaseline_integrity_file = self::is_nonbaseline_integrity_file( $category, $component_type, $status, $detection_type, $policy_reason );
        $is_ignored = ! empty( $row['is_ignored'] );

        $extension = self::get_file_extension( $file_path );
        $viewable_extensions = [ 'php', 'js', 'css', 'txt', 'html', 'json' ];
        $fake_image_viewable_extensions = [ 'jpg', 'jpeg', 'png', 'gif', 'ico', 'svg', 'webp' ];
        $can_view_source        = in_array( $extension, $viewable_extensions, true )
            || ( $is_fake_image_issue && in_array( $extension, $fake_image_viewable_extensions, true ) );
        $can_mutate_file        = Capabilities::can_modify_scanner_file( $file_path, $component_type );
        $repair_entitled        = self::allowsRepair();
        $repair_supported       = array_key_exists( 'repair_available', $data ) && wp_validate_boolean( $data['repair_available'] );
        $can_fetch_clean_reference = $repair_entitled && $repair_supported;
        $can_repair             = $repair_entitled && $repair_supported && $can_mutate_file;
        $can_show_repair_upsell = ! $repair_entitled && $repair_supported && $can_mutate_file;
        $can_delete             = self::allows_delete_action( $row ) && $can_mutate_file;

        $protection_tier = self::get_file_protection_tier( $file_path );
        if ( $protection_tier === 'locked' ) {
            $can_delete = false;
            $can_repair = false;
            $can_show_repair_upsell = false;
            $can_view_source = false;
        } elseif ( $protection_tier === 'download_first' ) {
            $can_repair = false;
            $can_show_repair_upsell = false;
        }
        $can_view_diff = $can_view_source
            && $can_fetch_clean_reference
            && ! $is_nonbaseline_integrity_file
            && ! $is_fake_image_issue
            && self::supports_reference_diff( $row, $data, $category, $component_type );

        $policy = [
            'primary' => null,
            'header_secondary' => [],
            'footer' => [],
            'actions' => [],
        ];

        $quarantine_retention_days = \SiteFort\Modules\Scanner\Service\QuarantineService::get_retention_days();
        $repair_upgrade_action = [
            'disabled'             => true,
            'disabled_reason'      => __( 'Upgrade to Pro to repair this file from a verified clean copy.', 'sitefort' ),
            'disabled_tooltip'     => __( 'Upgrade to Pro to repair this file from a verified clean copy.', 'sitefort' ),
            'requires_entitlement' => 'repair.enabled',
            'requires_plan'        => 'pro',
            'upgrade_url'          => self::REPAIR_UPGRADE_URL,
        ];

        $build_quarantine_option = static function ( string $action_key, bool $default_checked, string $label, bool $required = false ) use ( $category, $protection_tier, $quarantine_retention_days ): ?array {
            if ( ! in_array( $category, [ 'malware', 'integrity' ], true ) ) {
                return null;
            }
            if ( $protection_tier !== null ) {
                return null;
            }

            return [
                'available'        => true,
                'default_checked'  => $default_checked,
                'label'            => $label,
                'retention_days'   => $quarantine_retention_days,
                'source_action'    => $action_key,
                'required'         => $required,
            ];
        };

        $add_action = static function ( array &$policy_ref, string $key, string $label, string $variant, string $placement = 'header', bool $requires_confirm = false, string $confirm_message = '', array $extra = [] ): void {
            $policy_ref['actions'][ $key ] = [
                'label' => $label,
                'variant' => $variant,
            ];
            if ( $requires_confirm ) {
                $policy_ref['actions'][ $key ]['requires_confirm'] = true;
            }
            if ( $confirm_message !== '' ) {
                $policy_ref['actions'][ $key ]['confirm_message'] = $confirm_message;
            }
            foreach ( $extra as $extra_key => $extra_value ) {
                $policy_ref['actions'][ $key ][ $extra_key ] = $extra_value;
            }

            if ( $placement === 'header' || $placement === 'both' ) {
                if ( ! in_array( $key, $policy_ref['header_secondary'], true ) ) {
                    $policy_ref['header_secondary'][] = $key;
                }
            }
            if ( $placement === 'footer' || $placement === 'both' ) {
                if ( ! in_array( $key, $policy_ref['footer'], true ) ) {
                    $policy_ref['footer'][] = $key;
                }
            }
        };

        $set_primary = static function ( array &$policy_ref, string $key, string $label, string $variant, bool $requires_confirm = false, string $confirm_message = '', array $extra = [] ) use ( $add_action ): void {
            $add_action( $policy_ref, $key, $label, $variant, 'header', $requires_confirm, $confirm_message, $extra );
            $policy_ref['primary'] = $key;
        };

        switch ( $category ) {
            case 'blocklist':
				if ( ( $data['subtype'] ?? '' ) === 'database_external_domain' ) {
					$post_id = ( $data['entity_type'] ?? '' ) === 'post' ? (int) ( $data['post_id'] ?? 0 ) : 0;
					if ( $post_id > 0 && current_user_can( 'edit_post', $post_id ) ) {
						$edit_label = get_post_type( $post_id ) === 'page' ? __('Edit Page', 'sitefort') : __('Edit Post', 'sitefort');
						$set_primary( $policy, 'edit', $edit_label, 'primary' );
					}
                }
                break;

            case 'sensitive_data':
                $available_actions = [];
                if ( isset( $data['available_actions'] ) && is_array( $data['available_actions'] ) ) {
                    foreach ( $data['available_actions'] as $action_key ) {
                        if ( is_string( $action_key ) ) {
                            $available_actions[] = sanitize_key( $action_key );
                        }
                    }
                }
                $available_actions = array_values( array_unique( array_filter( $available_actions ) ) );
                $has_explicit_actions = ! empty( $available_actions );
                $supports_protect = ! $has_explicit_actions || in_array( 'protect', $available_actions, true );
                $supports_delete = ( ! $has_explicit_actions || in_array( 'delete', $available_actions, true ) ) && $can_delete;
                $supports_view = ! $has_explicit_actions || in_array( 'view', $available_actions, true );
                $preferred_action = sanitize_key( (string) ( $data['preferred_action'] ?? '' ) );

                $delete_confirm = __('Delete this file permanently? This action cannot be undone.', 'sitefort');
                if ( $preferred_action === 'delete' && $supports_delete ) {
                    $set_primary( $policy, 'delete', __('Delete File', 'sitefort'), 'danger', true, $delete_confirm );
                } elseif ( $supports_protect ) {
                    $set_primary( $policy, 'protect', __('Restrict Access', 'sitefort'), 'primary' );
                } elseif ( $supports_delete ) {
                    $set_primary( $policy, 'delete', __('Delete File', 'sitefort'), 'danger', true, $delete_confirm );
                }

                if ( $supports_delete && $policy['primary'] !== 'delete' ) {
                    $add_action( $policy, 'delete', __('Delete File', 'sitefort'), 'danger', 'header', true, $delete_confirm );
                }
                if ( $supports_protect && $policy['primary'] !== 'protect' ) {
                    $add_action( $policy, 'protect', __('Restrict Access', 'sitefort'), 'primary', 'header' );
                }
                if ( $supports_view && $can_view_source ) {
                    $add_action( $policy, 'view', __('View File', 'sitefort'), 'secondary', 'footer' );
                }
                break;

            case 'malware':
                $delete_confirm_malware = __('Delete this file permanently? This action cannot be undone.', 'sitefort');
                $requires_delete_quarantine = self::requires_delete_quarantine( $row );
                $delete_quarantine_option = $build_quarantine_option(
                    'delete',
                    $requires_delete_quarantine,
                    $requires_delete_quarantine
                        ? __( 'Required: save encrypted quarantine copy before deleting core file', 'sitefort' )
                        : sprintf( /* translators: %1$s: quarantine retention period in days. */ __('Keep quarantined copy for %1$s days', 'sitefort'), $quarantine_retention_days),
                    $requires_delete_quarantine
                );
                if ( $can_repair ) {
                    $set_primary(
                        $policy,
                        'repair',
                        __('Repair File', 'sitefort'),
                        'primary',
                        false,
                        '',
                        [
                            'quarantine_option' => $build_quarantine_option( 'repair', true, __('Quarantine current file before repair', 'sitefort') ),
                        ]
                    );
                    if ( $can_delete ) {
                        $add_action(
                            $policy,
                            'delete',
                            __('Delete File', 'sitefort'),
                            'danger',
                            'header',
                            true,
                            $delete_confirm_malware,
                            [
                                'quarantine_option' => $delete_quarantine_option,
                            ]
                        );
                    }
                } elseif ( $can_show_repair_upsell ) {
                    $set_primary(
                        $policy,
                        'repair',
                        __('Repair File', 'sitefort'),
                        'primary',
                        false,
                        '',
                        $repair_upgrade_action
                    );
                    if ( $can_delete ) {
                        $add_action(
                            $policy,
                            'delete',
                            __('Delete File', 'sitefort'),
                            'danger',
                            'header',
                            true,
                            $delete_confirm_malware,
                            [
                                'quarantine_option' => $delete_quarantine_option,
                            ]
                        );
                    }
                } elseif ( $can_delete ) {
                    $set_primary(
                        $policy,
                        'delete',
                        __('Delete File', 'sitefort'),
                        'danger',
                        true,
                        $delete_confirm_malware,
                        [
                            'quarantine_option' => $delete_quarantine_option,
                        ]
                    );
                }
                if ( $can_view_diff ) {
                    $add_action( $policy, 'view', __('View Diff', 'sitefort'), 'secondary', 'footer' );
                } elseif ( $can_view_source ) {
                    $add_action( $policy, 'view', __('View File', 'sitefort'), 'secondary', 'footer' );
                }
                break;

            case 'vulnerability':
                if ( $component_type === 'theme' ) {
                    $set_primary( $policy, 'update', __('Update Theme', 'sitefort'), 'primary' );
                } elseif ( $component_type === 'core' ) {
                    $set_primary( $policy, 'update', __('Update WordPress', 'sitefort'), 'primary' );
                } else {
                    $set_primary( $policy, 'update', __('Update Plugin', 'sitefort'), 'primary' );
                }
                break;

            case 'integrity':
                $delete_confirm_integrity = __('Delete this file permanently? This action cannot be undone.', 'sitefort');
                if ( $is_fake_image_issue ) {
                    if ( $can_delete ) {
                        $set_primary(
	                            $policy,
	                            'delete',
	                            __('Delete File', 'sitefort'),
	                            'danger',
	                            true,
	                            $delete_confirm_integrity,
	                            [
                                'quarantine_option' => $build_quarantine_option( 'delete', false, sprintf( /* translators: %1$s: quarantine retention period in days. */ __('Keep quarantined copy for %1$s days', 'sitefort'), $quarantine_retention_days) ),
                            ]
                        );
                    }

                    if ( $can_view_source ) {
                        $add_action( $policy, 'view', __('View File', 'sitefort'), 'secondary', 'footer' );
                    }
                } elseif ( $is_nonbaseline_integrity_file && $can_delete ) {
                    $set_primary(
                        $policy,
                        'delete',
	                        __('Delete File', 'sitefort'),
	                        'danger',
                        true,
                        $delete_confirm_integrity,
                        [
                            'quarantine_option' => $build_quarantine_option( 'delete', false, sprintf( /* translators: %1$s: quarantine retention period in days. */ __('Keep quarantined copy for %1$s days', 'sitefort'), $quarantine_retention_days) ),
                        ]
                    );
                } elseif ( $can_repair ) {
                    $set_primary(
                        $policy,
                        'repair',
                        __('Repair File', 'sitefort'),
                        'primary',
                        false,
                        '',
                        [
                            'quarantine_option' => $build_quarantine_option( 'repair', true, __('Quarantine current file before repair', 'sitefort') ),
                        ]
                    );
                } elseif ( $can_show_repair_upsell ) {
                    $set_primary(
                        $policy,
                        'repair',
                        __('Repair File', 'sitefort'),
                        'primary',
                        false,
                        '',
                        $repair_upgrade_action
                    );
                }
                if ( ! $is_fake_image_issue && $can_view_diff ) {
                    $add_action( $policy, 'view', __('View Diff', 'sitefort'), 'secondary', 'footer' );
                } elseif ( ! $is_fake_image_issue && $can_view_source ) {
                    $add_action( $policy, 'view', __('View File', 'sitefort'), 'secondary', 'footer' );
                }
                if ( $can_delete && $policy['primary'] !== 'delete' ) {
                    $add_action(
                        $policy,
                        'delete',
                        __('Delete File', 'sitefort'),
                        'danger',
                        'header',
                        true,
                        $delete_confirm_integrity,
                        [
                            'quarantine_option' => $build_quarantine_option( 'delete', false, sprintf( /* translators: %1$s: quarantine retention period in days. */ __('Keep quarantined copy for %1$s days', 'sitefort'), $quarantine_retention_days) ),
                        ]
                    );
                }
                break;

            case 'content':
                if ( ! empty( $data['edit_url'] ) ) {
                    $table = sanitize_key( (string) ( $data['table'] ?? '' ) );
                    $label = ( $table === 'comments' ) ? __('Edit Comment', 'sitefort') : ( $table === 'posts' ? __('Edit Post', 'sitefort') : __('Edit', 'sitefort') );
                    $set_primary( $policy, 'edit', $label, 'primary' );
                }
                break;

            case 'user':
                $reason = self::resolve_user_reason( $row );
                $user_id = $data['user_id'] ?? null;
                $metadata_review_reasons = [ 'malformed_privileged_capability_meta', 'inconsistent_privileged_user_level' ];
                if ( is_numeric( $user_id ) && (int) $user_id > 0 ) {
                    $target_user_id = (int) $user_id;
                    if ( $reason === 'hidden_privileged_user' ) {
                        if ( self::can_edit_user_remediation_target( $target_user_id ) ) {
                            $set_primary( $policy, 'edit_user', __('Review User', 'sitefort'), 'primary' );
                        }
                        if ( self::can_delete_user_remediation_target( $target_user_id ) ) {
                            $add_action(
                                $policy,
                                'delete_user',
                                __('Delete User', 'sitefort'),
                                'danger',
                                'footer',
                                true,
                                __('Delete this user account permanently? This action cannot be undone.', 'sitefort')
                            );
                        }
                    } elseif ( in_array( $reason, $metadata_review_reasons, true ) ) {
                        if ( self::can_edit_user_remediation_target( $target_user_id ) ) {
                            $set_primary( $policy, 'edit_user', __('Review User', 'sitefort'), 'primary' );
                        }
                    } elseif ( self::can_delete_user_remediation_target( $target_user_id ) ) {
                        $set_primary(
                            $policy,
                            'delete_user',
                            __('Delete User', 'sitefort'),
                            'danger',
                            true,
                            __('Delete this user account permanently? This action cannot be undone.', 'sitefort')
                        );
                    }
                    if ( self::can_edit_user_remediation_target( $target_user_id ) ) {
                        if ( $reason === 'weak_password' ) {
                            $add_action( $policy, 'update_password', __('Update Password', 'sitefort'), 'secondary', 'header' );
                        } elseif ( $policy['primary'] !== 'edit_user' ) {
                            $add_action( $policy, 'edit_user', __('Edit User', 'sitefort'), 'secondary', 'header' );
                        }
                    }
                } elseif ( $reason === 'ghost_users' ) {
                    $set_primary( $policy, 'view_db', __('Review Users', 'sitefort'), 'primary' );
                }
                break;

            case 'skipped':
                if ( $can_delete ) {
                    $set_primary( $policy, 'delete', __('Delete File', 'sitefort'), 'danger', true, __('Delete this file permanently? This action cannot be undone.', 'sitefort') );
                }
                break;

            default:
                if ( $can_view_source ) {
                    $add_action( $policy, 'view', __('View File', 'sitefort'), 'secondary', 'footer' );
                }
                break;
        }

        if ( $protection_tier === 'download_first' && $file_path !== '' ) {
            if ( $policy['primary'] === null ) {
                $set_primary( $policy, 'download', __('Download Copy', 'sitefort'), 'secondary' );
            } else {
                $add_action( $policy, 'download', __('Download Copy', 'sitefort'), 'secondary', 'header' );
            }
            if ( isset( $policy['actions']['delete'] ) ) {
                $policy['actions']['delete']['confirm_message'] = __('Download a backup copy before deleting this file. Deletion may affect site URL routing, access rules, or firewall protection and cannot be undone.', 'sitefort');
            }
        }

        $add_action( $policy, 'fixed', __('Mark as Fixed', 'sitefort'), 'success', 'footer' );
        if ( $is_ignored ) {
            $add_action( $policy, 'unignore', __('Stop Ignoring', 'sitefort'), 'secondary', 'header' );
        } else {
            $add_action( $policy, 'ignore', __('Ignore', 'sitefort'), 'secondary', 'header' );
        }

        if ( is_string( $policy['primary'] ) && $policy['primary'] !== '' ) {
            $policy['header_secondary'] = array_values(
                array_filter(
                    $policy['header_secondary'],
                    static fn( $key ) => $key !== $policy['primary']
                )
            );
            $policy['footer'] = array_values(
                array_filter(
                    $policy['footer'],
                    static fn( $key ) => $key !== $policy['primary']
                )
            );
        }

        return $policy;
    }

    /**
     * Normalize low-level issue type to UI category.
     *
     * @param string $type
     * @return string
     */
    private static function normalize_issue_category( string $type ): string {
        $type = sanitize_key( strtolower( $type ) );

        switch ( $type ) {
            case 'malware':
                return 'malware';
            case 'user':
                return 'user';
            case 'content':
            case 'content_group':
            case 'post':
            case 'posts':
            case 'page':
            case 'comment':
            case 'comments':
            case 'option':
            case 'options':
            case 'postmeta':
            case 'usermeta':
            case 'termmeta':
                return 'content';
            case 'vulnerability':
            case 'vulnerability_group':
                return 'vulnerability';
            case 'sensitive_data':
                return 'sensitive_data';
            case 'integrity':
            case 'fake_image':
            case 'core':
            case 'modified':
                return 'integrity';
            case 'blocklist':
                return 'blocklist';
            case 'site_health':
            case 'hardening':
                return 'hardening';
            case 'system_error':
            case 'failed':
                return 'failed';
            case 'skipped':
                return 'skipped';
            default:
                return 'unknown';
        }
    }

    /**
     * Infer component type from issue payload.
     *
     * @param array $row
     * @return string
     */
    private static function infer_component_type( array $row ): string {
        $data = ( isset( $row['data'] ) && is_array( $row['data'] ) ) ? $row['data'] : [];
        $from_data = sanitize_key( (string) ( $data['component_type'] ?? '' ) );
        $path = (string) ( $row['file'] ?? $row['file_path'] ?? '' );

        if ( $path !== '' && Capabilities::infer_scanner_file_component_type( $path ) === 'core' ) {
            return 'core';
        }

        if ( in_array( $from_data, [ 'plugin', 'theme', 'uploads' ], true ) ) {
            return $from_data;
        }

        if ( $path === '' ) {
            return $from_data === 'core' ? 'core' : 'unknown';
        }

        $normalized_path = strtolower( self::normalize_relative_file_path( $path ) );
        if ( $normalized_path === '' ) {
            $normalized_path = strtolower( ltrim( wp_normalize_path( $path ), '/' ) );
        }

        if (
            $from_data === 'core'
            && (
                strpos( $normalized_path, 'wp-admin/' ) === 0
                || strpos( $normalized_path, 'wp-includes/' ) === 0
                || self::is_known_root_core_file( $normalized_path )
                || self::is_root_core_integrity_finding( $row, $normalized_path )
            )
        ) {
            return 'core';
        }

        if ( strpos( $normalized_path, 'wp-content/plugins/' ) === 0 ) {
            return 'plugin';
        }
        if ( strpos( $normalized_path, 'wp-content/themes/' ) === 0 ) {
            return 'theme';
        }
        if ( strpos( $normalized_path, 'wp-content/uploads/' ) === 0 ) {
            return 'uploads';
        }
        if (
            strpos( $normalized_path, 'wp-admin/' ) === 0
            || strpos( $normalized_path, 'wp-includes/' ) === 0
            || self::is_known_root_core_file( $normalized_path )
            || self::is_root_core_integrity_finding( $row, $normalized_path )
        ) {
            return 'core';
        }

        return 'unknown';
    }

    /**
     * Infer component slug from row metadata/path.
     *
     * @param array $row
     * @param string $component_type
     * @return string
     */
    private static function infer_component_slug( array $row, string $component_type ): string {
        $data = ( isset( $row['data'] ) && is_array( $row['data'] ) ) ? $row['data'] : [];
        $slug = sanitize_key( (string) ( $row['slug'] ?? $data['slug'] ?? '' ) );
        if ( $slug !== '' ) {
            return $slug;
        }

        $path = (string) ( $row['file'] ?? $row['file_path'] ?? '' );
        if ( $path === '' ) {
            return '';
        }

        $needle = $component_type === 'plugin' ? '/plugins/' : ( $component_type === 'theme' ? '/themes/' : '' );
        if ( $needle === '' || strpos( $path, $needle ) === false ) {
            return '';
        }

        $parts = explode( $needle, $path, 2 );
        if ( count( $parts ) < 2 ) {
            return '';
        }
        $tail = explode( '/', ltrim( $parts[1], '/' ) );
        return sanitize_key( (string) ( $tail[0] ?? '' ) );
    }

    /**
     * Resolve user finding reason from data/legacy id patterns.
     *
     * @param array $row
     * @return string
     */
    private static function resolve_user_reason( array $row ): string {
        $data = ( isset( $row['data'] ) && is_array( $row['data'] ) ) ? $row['data'] : [];
        $reason = sanitize_key( (string) ( $data['reason'] ?? '' ) );
        if ( in_array( $reason, [
            'scan_timeout',
            'pattern_and_meta',
            'missing_meta',
            'pattern_match',
            'weak_password',
            'ghost_users',
            'scan_failed',
            'privileged_account_scan_failed',
            'user_intelligence_sync_failed',
            'password_dictionary_sync_failed',
            'hidden_privileged_user',
            'shadow_manage_capability',
            'inconsistent_privileged_user_level',
            'privileged_creation_event_anomaly',
            'malformed_privileged_capability_meta',
        ], true ) ) {
            return $reason;
        }

        $issue_id = strtolower( (string) ( $row['id'] ?? $row['issue_hash'] ?? '' ) );
        if ( strpos( $issue_id, 'weak_password_' ) === 0 ) {
            return 'weak_password';
        }
        if ( strpos( $issue_id, 'malicious_admin_' ) === 0 ) {
            return 'pattern_and_meta';
        }
        if ( strpos( $issue_id, 'script_admin_' ) === 0 ) {
            return 'missing_meta';
        }
        if ( strpos( $issue_id, 'suspicious_user_' ) === 0 ) {
            return 'pattern_match';
        }
        if ( $issue_id === 'ghost_users_count' ) {
            return 'ghost_users';
        }
        if ( strpos( $issue_id, 'hidden_privileged_user_' ) === 0 ) {
            return 'hidden_privileged_user';
        }
        if ( strpos( $issue_id, 'shadow_manage_capability_' ) === 0 ) {
            return 'shadow_manage_capability';
        }
        if ( strpos( $issue_id, 'inconsistent_privileged_user_level_' ) === 0 ) {
            return 'inconsistent_privileged_user_level';
        }
        if ( strpos( $issue_id, 'privileged_creation_event_anomaly_' ) === 0 ) {
            return 'privileged_creation_event_anomaly';
        }
        if ( strpos( $issue_id, 'malformed_privileged_capability_meta_' ) === 0 ) {
            return 'malformed_privileged_capability_meta';
        }
        if ( $issue_id === 'user_scan_timeout' ) {
            return 'scan_timeout';
        }

        $hidden_count = $data['hidden_count'] ?? null;
        if ( is_numeric( $hidden_count ) && (int) $hidden_count > 0 ) {
            return 'ghost_users';
        }

        $last_page = $data['last_page'] ?? null;
        $last_user = $data['last_user'] ?? null;
        if ( ( is_numeric( $last_page ) && (int) $last_page > 0 )
            || ( is_numeric( $last_user ) && (int) $last_user > 0 )
            || ( is_string( $last_user ) && trim( $last_user ) !== '' ) ) {
            return 'scan_timeout';
        }

        return 'unknown';
    }

    /**
     * Extract lowercase file extension from path.
     *
     * @param string $path
     * @return string
     */
    private static function get_file_extension( string $path ): string {
        if ( $path === '' || strpos( $path, '.' ) === false ) {
            return '';
        }
        $ext = pathinfo( $path, PATHINFO_EXTENSION );
        return sanitize_key( strtolower( (string) $ext ) );
    }
}
