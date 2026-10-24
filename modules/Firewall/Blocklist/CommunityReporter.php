<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

use SiteFort\Modules\Cloud\SecureApi;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class CommunityReporter {

    public static function deliver(): void {
        if ( ! CommunityFeed::connected() ) {
            return;
        }

        [ $stats, $through ] = ProtectionStats::pending();
        $batch = ReportBuffer::peek();
        if ( $batch === [] && $stats === [] ) {
            ProtectionStats::acknowledge( $through );
            return;
        }

        $reports = array_map( static function ( array $report ): array {
            $observed = max( 1, (int) ( $report['observed_at'] ?? time() ) );
            return [
                'event_id'    => substr( hash( 'sha256', $report['ip'] . '|' . $report['type'] . '|' . $observed ), 0, 40 ),
                'revision'    => $observed,
                'ip'          => $report['ip'],
                'type'        => $report['type'],
                'observed_at' => $observed,
            ];
        }, $batch );
        // Include stats in the receipt identity.
        $value = [ 'reports' => $reports, 'stats' => $stats ];
        $value = [ 'batch_id' => hash( 'sha256', (string) wp_json_encode( $value ) ) ] + $value;

        $ack = SecureApi::from_settings()->post( 'services/intelligence/community-reports', $value );
        if ( ! is_array( $ack ) || ( $ack['batch_id'] ?? '' ) !== $value['batch_id'] ) {
            return;
        }
        if ( $batch !== [] && ! empty( $ack['durably_saved'] ) ) {
            ReportBuffer::remove( $batch );
        }
        if ( ! empty( $ack['stats_saved'] ) ) {
            ProtectionStats::acknowledge( $through );
        }
    }
}
