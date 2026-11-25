<?php

declare(strict_types=1);

namespace SiteFort\Modules\AuditLog;

use SiteFort\Includes\Module_Loader;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class ContentChangeMonitor {

    private const POST_TYPES = [ 'post', 'page', 'wp_template', 'wp_template_part', 'wp_block', 'wp_navigation' ];

    private const FIELDS = [
        'post_title'    => 'title',
        'post_content'  => 'content',
        'post_excerpt'  => 'excerpt',
        'post_status'   => 'status',
        'post_author'   => 'author',
        'post_name'     => 'slug',
        'post_password' => 'password',
        'post_parent'   => 'parent',
        'post_date'     => 'date',
        'post_type'     => 'type',
    ];
    private const PUBLISHING_STATUSES = [ 'publish', 'future', 'private' ];
    private const DELETED = 'deleted';
    private const ROW_LIMIT = 50;

    private int $principal = -1;
    /** @var array<int,bool> */
    private array $verified = [];
    /** @var string[]|null */
    private ?array $post_types = null;
    /** @var array<string,array<string,mixed>> */
    private array $verdicts = [];
    /** @var array<string,array<string,mixed>> */
    private array $pending = [];
    /** @var array<string,int> */
    private array $revisions = [];
    /** @var array<string,bool> */
    private array $direct = [];
    private int $rows = 0;
    private int $overflow = 0;

    public function register( Module_Loader $loader ): void {
        if ( did_action( 'set_current_user' ) ) {
            $this->principal = get_current_user_id();
        }

        $loader->add_action( 'set_current_user', $this, 'track_principal', 1, 0 );
        $loader->add_filter( 'determine_current_user', $this, 'track_authentication', PHP_INT_MAX, 1 );
        $loader->add_filter( 'authenticate', $this, 'track_authentication', PHP_INT_MAX, 1 );
        $loader->add_action( 'wp_login', $this, 'track_login', 1, 2 );
        $loader->add_action( 'pre_post_update', $this, 'check_update', 10, 2 );
        $loader->add_action( 'transition_post_status', $this, 'track_direct_publish', 10, 3 );
        $loader->add_action( 'post_updated', $this, 'capture', 5, 3 );
        $loader->add_action( '_wp_put_post_revision', $this, 'track_revision', 10, 2 );
        $loader->add_action( 'wp_after_insert_post', $this, 'emit', 20, 4 );
        $loader->add_action( 'before_delete_post', $this, 'record_deletion', 10, 2 );
        $loader->add_action( 'shutdown', $this, 'flush', 1, 0 );
    }

    // The account the request authenticated as; switching users without authenticating keeps it.
    public function track_principal(): void {
        $user_id = get_current_user_id();
        if ( $this->principal < 0 || 0 === $user_id || isset( $this->verified[ $user_id ] ) ) {
            $this->principal = $user_id;
        }
    }

    public function track_authentication( $user ) {
        $user_id = $user instanceof \WP_User ? (int) $user->ID : ( is_numeric( $user ) ? (int) $user : 0 );
        if ( $user_id > 0 ) {
            $this->verified[ $user_id ] = true;
        }

        return $user;
    }

    public function track_login( $user_login, $user = null ): void {
        if ( $user instanceof \WP_User ) {
            $this->verified[ (int) $user->ID ] = true;
            $this->principal = (int) $user->ID;
        }
    }

    // Runs before the write so capability checks see the post as it was.
    public function check_update( $post_id, $data ): void {
        $before = get_post( (int) $post_id );
        if ( ! $before instanceof \WP_Post || ! is_array( $data ) || ! AuditLog::is_enabled() ) {
            return;
        }

        $status = (string) ( $data['post_status'] ?? $before->post_status );
        if ( ! $this->in_scope( $before, $status ) ) {
            return;
        }

        $this->verdicts[ self::key( (int) $before->ID ) ] = $this->evaluate( $before, $status, (int) ( $data['post_author'] ?? $before->post_author ) );
    }

    // wp_publish_post() changes status without pre_post_update or post_updated.
    public function track_direct_publish( $new_status, $old_status, $post ): void {
        if ( 'publish' !== $new_status || in_array( $old_status, [ 'publish', 'new' ], true ) || ! $post instanceof \WP_Post ) {
            return;
        }

        $key = self::key( (int) $post->ID );
        if ( ! array_key_exists( $key, $this->verdicts ) ) {
            $this->direct[ $key ] = true;
        }
    }

    public function capture( $post_id, $after, $before ): void {
        if ( ! $after instanceof \WP_Post || ! $before instanceof \WP_Post ) {
            return;
        }

        $key = self::key( (int) $after->ID );
        if ( ! array_key_exists( $key, $this->verdicts ) ) {
            return;
        }

        $verdict = $this->verdicts[ $key ];
        unset( $this->verdicts[ $key ] );

        if ( isset( $this->pending[ $key ] ) ) {
            $this->pending[ $key ]['after']   = $after;
            $this->pending[ $key ]['verdict'] = self::merge_verdicts( $this->pending[ $key ]['verdict'], $verdict );
            return;
        }

        $this->pending[ $key ] = [
            'before'  => $before,
            'after'   => $after,
            'actor'   => get_current_user_id(),
            'blog_id' => get_current_blog_id(),
            'verdict' => $verdict,
        ];
    }

    public function track_revision( $revision_id, $post_id ): void {
        $key = self::key( (int) $post_id );
        if ( isset( $this->pending[ $key ] ) || isset( $this->direct[ $key ] ) ) {
            $this->revisions[ $key ] = (int) $revision_id;
        }
    }

    public function emit( $post_id, $post, $update, $post_before ): void {
        if ( ! $post instanceof \WP_Post ) {
            return;
        }

        $key    = self::key( (int) $post->ID );
        $direct = isset( $this->direct[ $key ] );
        unset( $this->direct[ $key ] );

        if ( isset( $this->pending[ $key ] ) ) {
            $entry = $this->pending[ $key ];
            unset( $this->pending[ $key ] );
            $this->write( $entry['before'], $post, $entry['verdict'], (int) $entry['actor'], (int) $entry['blog_id'] );
            return;
        }

        if ( ! $direct || ! $post_before instanceof \WP_Post || ! AuditLog::is_enabled() || ! $this->in_scope( $post_before, $post->post_status ) ) {
            return;
        }

        $this->write( $post_before, $post, $this->evaluate( $post_before, $post->post_status, (int) $post->post_author ), get_current_user_id(), get_current_blog_id() );
    }

    public function record_deletion( $post_id, $post = null ): void {
        $post = $post instanceof \WP_Post ? $post : get_post( (int) $post_id );
        if ( ! $post instanceof \WP_Post || ! $this->in_scope( $post, self::DELETED ) || ! AuditLog::is_enabled() ) {
            return;
        }

        $this->write( $post, null, $this->evaluate( $post, self::DELETED, (int) $post->post_author ), get_current_user_id(), get_current_blog_id() );
    }

    // Saves that skipped wp_after_insert_post.
    public function flush(): void {
        foreach ( $this->pending as $entry ) {
            $this->write( $entry['before'], $entry['after'], $entry['verdict'], (int) $entry['actor'], (int) $entry['blog_id'] );
        }
        $this->pending = [];

        if ( $this->overflow > 0 ) {
            AuditLog::add_log( 'Content Changed', [ 'more' => $this->overflow ], 'info', 'content' );
            $this->overflow = 0;
        }
    }

    private function in_scope( \WP_Post $before, string $status ): bool {
        if ( null === $this->post_types ) {
            $this->post_types = array_values( array_filter( (array) apply_filters( 'sitefort_audit_content_post_types', self::POST_TYPES ), 'is_string' ) );
        }

        return in_array( $before->post_type, $this->post_types, true )
            && ( 'publish' === $before->post_status || 'publish' === $status );
    }

    /** @return array<string,mixed> */
    private function evaluate( \WP_Post $before, string $status, int $author ): array {
        if ( AuditContext::is_system_channel() ) {
            return [];
        }

        $actor   = get_current_user_id();
        $subject = $this->principal >= 0 && $this->principal !== $actor ? $this->principal : $actor;

        if ( 0 === $subject ) {
            $verdict = [ 'reason' => 'unauthenticated' ];
            if ( $actor > 0 ) {
                $verdict['ran_as'] = self::login( $actor );
            }
            return $verdict;
        }

        $missing = self::missing_caps( $subject, $before, $status, $author );
        if ( empty( $missing ) ) {
            return [];
        }

        $verdict = [ 'reason' => 'missing_capability', 'missing_caps' => $missing, 'user_id' => $subject ];
        if ( $subject !== $actor ) {
            $verdict['ran_as'] = self::login( $actor );
        }

        return $verdict;
    }

    /** @return string[] */
    private static function missing_caps( int $user_id, \WP_Post $before, string $status, int $author ): array {
        $type = get_post_type_object( $before->post_type );
        if ( ! $type || ! $type->map_meta_cap ) {
            return [];
        }

        $removing = in_array( $status, [ 'trash', self::DELETED ], true ) || 'trash' === $before->post_status;
        $required = [ $removing ? 'delete_post' : 'edit_post' ];
        if ( ! $removing ) {
            if ( $author !== (int) $before->post_author ) {
                $required[] = $type->cap->edit_others_posts;
            }
            if ( $status !== $before->post_status && in_array( $status, self::PUBLISHING_STATUSES, true ) ) {
                $required[] = $type->cap->publish_posts;
            }
        }

        $missing = [];
        foreach ( $required as $cap ) {
            $meta = in_array( $cap, [ 'edit_post', 'delete_post' ], true );
            if ( $meta ? user_can( $user_id, $cap, (int) $before->ID ) : user_can( $user_id, $cap ) ) {
                continue;
            }

            $primitives = $meta ? map_meta_cap( $cap, $user_id, (int) $before->ID ) : [ $cap ];
            $gaps       = array_filter( $primitives, static fn( $primitive ): bool => ! user_can( $user_id, $primitive ) );
            $missing    = array_merge( $missing, empty( $gaps ) ? [ $cap ] : $gaps );
        }

        return array_values( array_unique( array_map( 'strval', $missing ) ) );
    }

    private function write( \WP_Post $before, ?\WP_Post $after, array $verdict, int $actor, int $blog_id ): void {
        $key      = self::key( (int) $before->ID, $blog_id );
        $revision = $this->revisions[ $key ] ?? 0;
        unset( $this->revisions[ $key ] );

        $changed = $after ? self::changed_fields( $before, $after ) : [];
        if ( $after && empty( $changed ) ) {
            return;
        }

        $current = $after ?? $before;
        $action  = self::action( $before, $after );
        $flagged = ! empty( $verdict ) && ! apply_filters( 'sitefort_audit_trusted_content_change', false, $current, $verdict );

        if ( ! $flagged ) {
            if ( 'all' !== AuditLog::level() ) {
                return;
            }
            if ( ++$this->rows > self::ROW_LIMIT ) {
                ++$this->overflow;
                return;
            }
        }

        $details = [
            'post_id'   => (int) $before->ID,
            'post_type' => (string) $current->post_type,
            'title'     => self::excerpt( (string) $current->post_title ),
            'action'    => $action,
        ];
        if ( is_multisite() ) {
            $details['blog_id'] = $blog_id;
        }
        if ( ! empty( $changed ) ) {
            $details['changed'] = $changed;
        }
        if ( $after && in_array( 'title', $changed, true ) ) {
            $details['previous_title'] = self::excerpt( (string) $before->post_title );
        }
        if ( $after && in_array( 'status', $changed, true ) ) {
            $details['status_from'] = (string) $before->post_status;
            $details['status_to']   = (string) $after->post_status;
        }
        if ( $after && in_array( 'author', $changed, true ) ) {
            $details['author_from'] = (int) $before->post_author;
            $details['author_to']   = (int) $after->post_author;
        }
        if ( $after && in_array( 'content', $changed, true ) ) {
            $details['length_from'] = strlen( (string) $before->post_content );
            $details['length_to']   = strlen( (string) $after->post_content );
        }
        if ( $after && $revision > 0 ) {
            $details['revision_id'] = $revision;
        }

        if ( ! $flagged ) {
            if ( $actor > 0 ) {
                $details['_actor_user_id'] = $actor;
            }
            AuditLog::add_log( 'Content Changed', $details, 'info', 'content' );
            return;
        }

        // Filed under the account that signed in; ran_as names the one the code switched to.
        $subject = (int) ( $verdict['user_id'] ?? 0 );
        unset( $verdict['user_id'] );
        $details = array_merge( $details, $verdict );
        if ( $subject > 0 ) {
            $details['_actor_user_id'] = $subject;
        } else {
            $details['_unauthenticated'] = true;
        }

        if ( 'unauthenticated' === $verdict['reason'] ) {
            AuditLog::add_log( 'Unauthenticated Content Change', $details, 'error', 'content' );
            return;
        }

        AuditLog::add_log( 'Unauthorized Content Change', $details, 'error', 'content' );
    }

    /** @return string[] */
    private static function changed_fields( \WP_Post $before, \WP_Post $after ): array {
        $changed = [];
        foreach ( self::FIELDS as $field => $label ) {
            if ( (string) $before->$field !== (string) $after->$field ) {
                $changed[] = $label;
            }
        }

        return $changed;
    }

    private static function action( \WP_Post $before, ?\WP_Post $after ): string {
        if ( ! $after ) {
            return 'deleted';
        }
        if ( 'trash' === $after->post_status && 'trash' !== $before->post_status ) {
            return 'trashed';
        }
        if ( 'trash' === $before->post_status && 'trash' !== $after->post_status ) {
            return 'restored';
        }
        if ( 'publish' === $after->post_status && 'publish' !== $before->post_status ) {
            return 'published';
        }
        if ( 'publish' === $before->post_status && 'publish' !== $after->post_status ) {
            return 'unpublished';
        }

        return 'updated';
    }

    private static function merge_verdicts( array $first, array $second ): array {
        if ( empty( $first ) ) {
            return $second;
        }
        if ( ! empty( $second['missing_caps'] ) ) {
            $first['missing_caps'] = array_values( array_unique( array_merge( (array) ( $first['missing_caps'] ?? [] ), $second['missing_caps'] ) ) );
        }

        return $first;
    }

    private static function key( int $post_id, ?int $blog_id = null ): string {
        return ( $blog_id ?? get_current_blog_id() ) . ':' . $post_id;
    }

    private static function login( int $user_id ): string {
        $user = get_userdata( $user_id );
        return $user instanceof \WP_User ? (string) $user->user_login : '#' . $user_id;
    }

    private static function excerpt( string $text ): string {
        return wp_html_excerpt( $text, 120, '…' );
    }
}
