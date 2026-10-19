<?php

declare(strict_types=1);

namespace SiteFort\Includes\CLI;

use SiteFort\Modules\TwoFactor\EnrollmentActions;
use SiteFort\Modules\TwoFactor\UserDirectory;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Inspect and recover SiteFort two-factor authentication for user accounts.
 *
 * ## EXAMPLES
 *
 *     wp sitefort 2fa list --status=overdue
 *     wp sitefort 2fa reset editor@example.com
 *     wp sitefort 2fa grace jane --days=7
 */
class TwoFactorCommand {

    /**
     * List accounts with their two-factor status.
     *
     * ## OPTIONS
     *
     * [--status=<status>]
     * : Filter by status.
     * ---
     * default: all
     * options:
     *   - all
     *   - enabled
     *   - grace
     *   - overdue
     *   - optional
     * ---
     *
     * [--role=<role>]
     * : Filter by role slug.
     *
     * [--format=<format>]
     * : Output format.
     * ---
     * default: table
     * options:
     *   - table
     *   - csv
     *   - json
     * ---
     *
     * @subcommand list
     */
    public function list_( $args, $assoc_args ): void {
        $rows = [];
        $page = 1;
        do {
            $result = UserDirectory::list( [
                'status'   => (string) ( $assoc_args['status'] ?? 'all' ),
                'role'     => (string) ( $assoc_args['role'] ?? '' ),
                'page'     => $page,
                'per_page' => 100,
            ] );
            foreach ( $result['items'] as $item ) {
                $rows[] = [
                    'ID'       => $item['id'],
                    'login'    => $item['login'],
                    'email'    => $item['email'],
                    'role'     => $item['role'],
                    'status'   => $item['status'],
                    'method'   => (string) $item['method'],
                    'deadline' => $item['deadline'] ? wp_date( 'Y-m-d H:i', $item['deadline'] ) : '',
                ];
            }
            ++$page;
        } while ( count( $rows ) < $result['total'] && ! empty( $result['items'] ) );

        \WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, [ 'ID', 'login', 'email', 'role', 'status', 'method', 'deadline' ] );
    }

    /**
     * Remove a user's two-factor credential, recovery codes, and trusted device.
     *
     * Accounts in an enforced role must set up two-factor authentication at the next sign-in.
     *
     * ## OPTIONS
     *
     * <user>
     * : User ID, login, or email.
     *
     * [--yes]
     * : Skip the confirmation prompt.
     */
    public function reset( $args, $assoc_args ): void {
        $user = $this->resolve_user( (string) $args[0] );
        \WP_CLI::confirm( sprintf( 'Reset two-factor authentication for %s?', $user->user_login ), $assoc_args );

        $result = EnrollmentActions::reset( $user, null );
        if ( is_wp_error( $result ) ) {
            \WP_CLI::error( $result->get_error_message() );
        }

        \WP_CLI::success( $result['enforced']
            ? sprintf( 'Two-factor authentication reset for %s. Setup is required at the next sign-in.', $user->user_login )
            : sprintf( 'Two-factor authentication reset for %s.', $user->user_login ) );
    }

    /**
     * Set a user's two-factor setup deadline relative to now.
     *
     * ## OPTIONS
     *
     * <user>
     * : User ID, login, or email.
     *
     * --days=<days>
     * : Days from now, 1 to 30.
     */
    public function grace( $args, $assoc_args ): void {
        $user   = $this->resolve_user( (string) $args[0] );
        $days   = (int) ( $assoc_args['days'] ?? 0 );
        $result = EnrollmentActions::set_deadline( $user, $days, null );
        if ( is_wp_error( $result ) ) {
            \WP_CLI::error( $result->get_error_message() );
        }

        \WP_CLI::success( sprintf( 'Two-factor setup deadline for %1$s set to %2$d day(s) from now.', $user->user_login, max( 1, min( 30, $days ) ) ) );
    }

    private function resolve_user( string $identifier ): \WP_User {
        $user = is_numeric( $identifier )
            ? get_user_by( 'id', (int) $identifier )
            : ( is_email( $identifier ) ? get_user_by( 'email', $identifier ) : get_user_by( 'login', $identifier ) );

        if ( ! $user instanceof \WP_User ) {
            \WP_CLI::error( sprintf( 'User not found: %s', $identifier ) );
        }

        return $user;
    }
}
