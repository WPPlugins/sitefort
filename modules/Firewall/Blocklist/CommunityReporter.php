<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Firewall\ExploitProtection\ExploitCounters;
use SiteFort\Modules\Firewall\ExploitProtection\ExploitPolicy;
use SiteFort\Modules\Firewall\ExploitProtection\ExploitState;
use SiteFort\Modules\Firewall\FirewallLogger;
use SiteFort\Modules\Firewall\FirewallSettings;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/** One signed report with a part per feature that is on: Network Threat Protection and `vpatch`. */
final class CommunityReporter {

    public static function deliver(): void {
        if ( ! CommunityFeed::connected() ) {
            return;
        }

        // Gate blocks reach the log through this import.
        FirewallLogger::ingest_waf_log();
        $network = ! empty( FirewallSettings::get()['blocklist_enabled'] );
        [ $stats, $through ] = $network ? ProtectionStats::pending() : [ [], 0 ];
        $batch  = $network ? ReportBuffer::peek() : [];
        $vpatch = ExploitPolicy::reporting();
        [ $counts, $counted ] = $vpatch ? ExploitCounters::pending() : [ [], 0 ];
        $state  = $vpatch ? ExploitState::pending() : null;
        // Empty completed hours have nothing to send; advance past them.
        if ( $network && $stats === [] ) {
            ProtectionStats::acknowledge( $through );
        }
        if ( $vpatch && $counts === [] ) {
            ExploitCounters::acknowledge( [], $counted );
        }
        if ( $batch === [] && $stats === [] && $counts === [] && $state === null ) {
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
        // Every included part is in the receipt identity.
        $value = [];
        if ( $reports !== [] ) {
            $value['reports'] = $reports;
        }
        if ( $stats !== [] ) {
            $value['stats'] = $stats;
        }
        if ( $counts !== [] || $state !== null ) {
            $value['vpatch'] = ( $counts !== [] ? [ 'counts' => $counts ] : [] ) + ( $state !== null ? [ 'state' => $state ] : [] );
        }
        $value = [ 'batch_id' => hash( 'sha256', (string) wp_json_encode( $value ) ) ] + $value;

        $ack = SecureApi::from_settings()->post( 'services/intelligence/community-reports', $value );
        if ( ! is_array( $ack ) || ( $ack['batch_id'] ?? '' ) !== $value['batch_id'] ) {
            return;
        }
        if ( $batch !== [] && ! empty( $ack['durably_saved'] ) ) {
            ReportBuffer::remove( $batch );
        }
        if ( $network && ! empty( $ack['stats_saved'] ) ) {
            ProtectionStats::acknowledge( $through );
        }
        // A replayed batch is also saved, with nothing accepted.
        if ( $counts !== [] && ! empty( $ack['vpatch_saved'] ) ) {
            ExploitCounters::acknowledge( $counts, $counted );
            if ( (int) ( $ack['vpatch_rejected'] ?? 0 ) > 0 ) {
                sitefort_log( 'SiteFort Exploit Protection: Intel rejected ' . (int) $ack['vpatch_rejected'] . ' count items.' );
            }
        }
        if ( $state !== null && ! empty( $ack['vpatch_saved'] ) ) {
            if ( ! empty( $ack['vpatch_state_saved'] ) ) {
                ExploitState::acknowledge( $state );
            } elseif ( array_key_exists( 'vpatch_state_saved', $ack ) ) {
                sitefort_log( 'SiteFort Exploit Protection: Intel rejected the reported rule state.' );
            }
        }
    }
}
