<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner;

use SiteFort\Modules\Scanner\Repository\IssueRepository;

if ( ! defined( 'ABSPATH' ) ) { exit; }


/**
 * Basic site health checks, staged once per scan by the startup preflight.
 */
class SiteHealth  {

    public function get_title() {
        return __('Site Health', 'sitefort');
    }

    public function run() {
        $issues = [];

        $disk_free = @disk_free_space( ABSPATH );
        if ( $disk_free !== false ) {
            if ( $disk_free < 100 * 1024 * 1024 ) {
                $key = 'site_health_disk_space_low';
                $issues[] = [
                    'id'       => 'disk_space_low',
                    'hash'     => IssueRepository::generateHash( 'site_health', $key ),
                    'type'     => 'site_health',
                    'severity' => 'medium',
                    'status'   => 'warning',

                    'message'  => sprintf( /* translators: %s: available disk space. */ __( 'Low disk space detected: %s', 'sitefort' ), size_format( $disk_free ) ),
                    'file'     => 'Disk Space',
                ];
            }
        }

        return [
            'issues' => $issues,
            'count'  => count( $issues )
        ];
    }
}
