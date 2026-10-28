<?php

declare(strict_types=1);

namespace SiteFort\Includes\CLI;

use SiteFort\Modules\Tools\WordfenceTwoFactorImport;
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
 *     wp sitefort 2fa import-wordfence --dry-run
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

    /**
     * Import authenticator app enrollments and unused recovery codes from Wordfence Login Security.
     *
     * Accounts already enrolled in SiteFort are skipped, so the command is safe to run again.
     *
     * ## OPTIONS
     *
     * [--dry-run]
     * : Report what would be imported without changing anything.
     *
     * [--yes]
     * : Skip the confirmation prompt.
     *
     * @subcommand import-wordfence
     */
    public function import_wordfence( $args, $assoc_args ): void {
        $importer  = new WordfenceTwoFactorImport( null );
        $readiness = $importer->readiness();
        foreach ( $readiness['blockers'] as $blocker ) {
            \WP_CLI::error( $blocker['message'] );
        }
        foreach ( $readiness['warnings'] as $warning ) {
            \WP_CLI::warning( $warning['message'] );
        }

        $total   = (int) ( WordfenceTwoFactorImport::status()['users'] ?? 0 );
        $preview = $this->drain_wordfence_batches( 'Reviewing Wordfence 2FA accounts', $total, static fn( int $after_id ) => $importer->preview( $after_id ) );
        $this->print_wordfence_outcomes( $preview );

        $ready = (int) ( $preview[ WordfenceTwoFactorImport::READY ] ?? 0 );
        if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'dry-run', false ) ) {
            return;
        }
        if ( 0 === $ready ) {
            \WP_CLI::success( 'No accounts need importing.' );
            return;
        }

        \WP_CLI::confirm( sprintf( 'Import %d account(s) from Wordfence?', $ready ), $assoc_args );

        $run_id = '';
        $result = $this->drain_wordfence_batches( 'Importing Wordfence 2FA accounts', $total, static function ( int $after_id ) use ( $importer, &$run_id ) {
            $batch = $importer->import( $after_id, $run_id );
            if ( ! is_wp_error( $batch ) ) {
                $run_id = $batch['run_id'];
            }

            return $batch;
        } );
        $this->print_wordfence_outcomes( $result );

        $failed = (int) ( $result[ WordfenceTwoFactorImport::FAILED ] ?? 0 );
        if ( $failed > 0 ) {
            \WP_CLI::error( sprintf( '%d account(s) could not be imported. Run the command again to retry them.', $failed ) );
        }
        \WP_CLI::success( sprintf( 'Imported %d account(s).', (int) ( $result[ WordfenceTwoFactorImport::IMPORTED ] ?? 0 ) ) );
    }

    /** @return array<string,int> */
    private function drain_wordfence_batches( string $label, int $total, callable $batch ): array {
        $counts   = [];
        $after_id = 0;
        $progress = \WP_CLI\Utils\make_progress_bar( $label, max( 1, $total ) );
        do {
            $result = $batch( $after_id );
            if ( is_wp_error( $result ) ) {
                $progress->finish();
                \WP_CLI::error( $result->get_error_message() );
            }
            foreach ( $result['counts'] as $outcome => $count ) {
                $counts[ $outcome ] = ( $counts[ $outcome ] ?? 0 ) + (int) $count;
            }
            $progress->tick( (int) $result['processed'] );
            $after_id = $result['next'];
        } while ( null !== $after_id );
        $progress->finish();

        return $counts;
    }

    /** @param array<string,int> $counts */
    private function print_wordfence_outcomes( array $counts ): void {
        $labels = [
            WordfenceTwoFactorImport::READY            => 'Ready to import',
            WordfenceTwoFactorImport::IMPORTED         => 'Imported',
            WordfenceTwoFactorImport::ALREADY_ENROLLED => 'Already enrolled in SiteFort',
            WordfenceTwoFactorImport::INACTIVE         => 'Not protected by Wordfence 2FA',
            WordfenceTwoFactorImport::NOT_PERMITTED    => 'Not editable by this account',
            WordfenceTwoFactorImport::USER_MISSING     => 'Deleted accounts',
            WordfenceTwoFactorImport::UNSUPPORTED      => 'Unreadable Wordfence data',
            WordfenceTwoFactorImport::FAILED           => 'Failed',
        ];
        $rows = [];
        foreach ( $labels as $outcome => $label ) {
            if ( ! empty( $counts[ $outcome ] ) ) {
                $rows[] = [ 'outcome' => $label, 'accounts' => $counts[ $outcome ] ];
            }
        }

        if ( empty( $rows ) ) {
            \WP_CLI::log( 'No Wordfence 2FA accounts found.' );
            return;
        }
        \WP_CLI\Utils\format_items( 'table', $rows, [ 'outcome', 'accounts' ] );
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
