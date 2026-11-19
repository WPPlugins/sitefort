<?php

declare(strict_types=1);

if ( ! function_exists( 'sitefort_waf_sanitize_server_scalar' ) ) {
    function sitefort_waf_sanitize_server_scalar( $value ): string {
        if ( ! is_scalar( $value ) ) {
            return '';
        }

        $value = (string) $value;
        $value = str_replace( "\0", '', $value );
        $value = preg_replace( '/[\x00-\x1F\x7F]/', '', $value );

        return is_string( $value ) ? $value : '';
    }
}

if ( ! defined( 'ABSPATH' ) ) {
    // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- runs before WordPress loads.
    $sitefort_waf_storage_script = sitefort_waf_sanitize_server_scalar( $_SERVER['SCRIPT_FILENAME'] ?? '' );
    if ( $sitefort_waf_storage_script !== '' && realpath( $sitefort_waf_storage_script ) === realpath( __FILE__ ) ) {
        http_response_code( 404 );
        exit;
    }
}

if ( ! function_exists( 'sitefort_waf_runtime_uses_mysqli' ) ) {
    function sitefort_waf_runtime_uses_mysqli( array $config ): bool {
        $backend = sitefort_waf_runtime_storage_backend( $config );

        return $backend === 'mysqli';
    }
}

if ( ! function_exists( 'sitefort_waf_runtime_storage_backend' ) ) {
    function sitefort_waf_runtime_storage_backend( array $config ): string {
        // A host-level selection is authoritative. This lets an immutable
        // platform recover from an older filesystem config that still names
        // the filesystem backend and move immediately to the current DB row.
        $backend = sitefort_waf_runtime_storage_constant_backend();
        if ( $backend === '' ) {
            $backend = strtolower( trim( (string) ( $config['runtime_storage_backend'] ?? '' ) ) );
        }

        return $backend === 'mysqli' ? 'mysqli' : 'filesystem';
    }
}

if ( ! function_exists( 'sitefort_waf_runtime_storage_constant_backend' ) ) {
    function sitefort_waf_runtime_storage_constant_backend(): string {
        $backend = '';
        if ( defined( 'SITEFORT_WAF_RUNTIME_STORAGE_BACKEND' ) ) {
            $backend = (string) constant( 'SITEFORT_WAF_RUNTIME_STORAGE_BACKEND' );
        } else {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- runs before WordPress loads.
            $backend = sitefort_waf_sanitize_server_scalar( $_SERVER['SITEFORT_WAF_RUNTIME_STORAGE_BACKEND'] ?? '' );
        }

        $backend = strtolower( trim( str_replace( "\0", '', $backend ) ) );

        return $backend === 'mysqli' ? 'mysqli' : '';
    }
}

if ( ! function_exists( 'sitefort_waf_runtime_storage_forced_mysqli' ) ) {
    function sitefort_waf_runtime_storage_forced_mysqli(): bool {
        return sitefort_waf_runtime_storage_constant_backend() === 'mysqli';
    }
}

if ( ! function_exists( 'sitefort_waf_storage_server_value' ) ) {
    function sitefort_waf_storage_server_value( string $key ): string {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- runs before WordPress loads.
        return sitefort_waf_sanitize_server_scalar( $_SERVER[ $key ] ?? '' );
    }
}

if ( ! function_exists( 'sitefort_waf_db_context' ) ) {
    /**
     * @return array{db:\mysqli,table_prefix:string,blog_id:int,verification_site_token:string}|null
     */
    function sitefort_waf_db_context( array $config, string $data_dir ): ?array {
        static $cache = [];

        if ( ! sitefort_waf_runtime_uses_mysqli( $config ) || ! class_exists( '\mysqli' ) ) {
            return null;
        }

        $encoded_cache_key = json_encode(
            [
                $config['db_table_prefix'] ?? '',
                $config['blog_id'] ?? 1,
                $config['internal_verification']['nonce_site_token'] ?? '',
                $data_dir,
            ]
        );
        $cache_key = md5( is_string( $encoded_cache_key ) ? $encoded_cache_key : $data_dir );

        if ( array_key_exists( $cache_key, $cache ) ) {
            return $cache[ $cache_key ];
        }

        $credentials = sitefort_waf_db_credentials( $config, $data_dir );
        if ( $credentials === null ) {
            $cache[ $cache_key ] = null;
            return null;
        }

        $table_prefix = sitefort_waf_valid_table_prefix( (string) ( $config['db_table_prefix'] ?? '' ) );
        if ( $table_prefix === '' ) {
            $table_prefix = sitefort_waf_valid_table_prefix( (string) ( $credentials['table_prefix'] ?? '' ) );
        }

        if ( $table_prefix === '' ) {
            $cache[ $cache_key ] = null;
            return null;
        }

        $host_parts = sitefort_waf_parse_db_host_parts( (string) $credentials['host'] );
        // phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_init -- Pre-WordPress WAF connects before $wpdb exists.
        $db = @mysqli_init();
        if ( ! $db instanceof \mysqli ) {
            $cache[ $cache_key ] = null;
            return null;
        }

        // phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_options -- Pre-WordPress WAF connects before $wpdb exists.
        @mysqli_options( $db, MYSQLI_OPT_CONNECT_TIMEOUT, 2 );

        // phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_real_connect -- Pre-WordPress WAF connects before $wpdb exists.
        $connected = @mysqli_real_connect(
            $db,
            $host_parts['host'],
            (string) $credentials['user'],
            (string) $credentials['password'],
            (string) $credentials['database'],
            $host_parts['port'],
            $host_parts['socket']
        );

        if ( ! $connected ) {
            $cache[ $cache_key ] = null;
            return null;
        }

        $charset = trim( (string) ( $credentials['charset'] ?? '' ) );
        if ( $charset !== '' ) {
            // phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_set_charset -- Pre-WordPress WAF connects before $wpdb exists.
            @mysqli_set_charset( $db, $charset );
        }

        $context = [
            'db' => $db,
            'table_prefix' => $table_prefix,
            'blog_id' => max( 1, (int) ( $config['blog_id'] ?? 1 ) ),
            'verification_site_token' => substr(
                (string) ( $config['internal_verification']['nonce_site_token'] ?? '' ),
                0,
                128
            ),
        ];

        $cache[ $cache_key ] = $context;

        return $context;
    }
}

if ( ! function_exists( 'sitefort_waf_db_credentials' ) ) {
    /**
     * @return array{database:string,user:string,password:string,host:string,charset:string,table_prefix:string}|null
     */
    function sitefort_waf_db_credentials( array $config, string $data_dir ): ?array {
        $host_credentials = sitefort_waf_host_db_credentials();
        if ( $host_credentials !== null ) {
            return $host_credentials;
        }

        $database = defined( 'DB_NAME' ) ? (string) constant( 'DB_NAME' ) : '';
        $user     = defined( 'DB_USER' ) ? (string) constant( 'DB_USER' ) : '';
        $password = defined( 'DB_PASSWORD' ) ? (string) constant( 'DB_PASSWORD' ) : '';
        $host     = defined( 'DB_HOST' ) ? (string) constant( 'DB_HOST' ) : '';
        $charset  = defined( 'DB_CHARSET' ) ? (string) constant( 'DB_CHARSET' ) : 'utf8mb4';
        $prefix   = isset( $GLOBALS['table_prefix'] ) && is_string( $GLOBALS['table_prefix'] )
            ? $GLOBALS['table_prefix']
            : '';

        if ( $database !== '' && $user !== '' && $host !== '' ) {
            return [
                'database' => $database,
                'user' => $user,
                'password' => $password,
                'host' => $host,
                'charset' => $charset,
                'table_prefix' => $prefix,
            ];
        }

        foreach ( sitefort_waf_wp_config_candidates( $data_dir ) as $candidate ) {
            $parsed = sitefort_waf_parse_wp_config_credentials( $candidate );
            if ( $parsed !== null ) {
                return $parsed;
            }
        }

        return null;
    }
}

if ( ! function_exists( 'sitefort_waf_host_db_credentials' ) ) {
    /**
     * Read credentials supplied by an immutable host's prepend wrapper.
     *
     * Dedicated names avoid defining WordPress's DB_* constants before
     * wp-config.php runs. The hosting integration may populate these from its
     * normal secret provider and must supply the table prefix used by the
     * installation owner's sitefort_waf_runtime table.
     *
     * @return array{database:string,user:string,password:string,host:string,charset:string,table_prefix:string}|null
     */
    function sitefort_waf_host_db_credentials(): ?array {
        $names = [
            'database'     => 'SITEFORT_WAF_DB_NAME',
            'user'         => 'SITEFORT_WAF_DB_USER',
            'password'     => 'SITEFORT_WAF_DB_PASSWORD',
            'host'         => 'SITEFORT_WAF_DB_HOST',
            'charset'      => 'SITEFORT_WAF_DB_CHARSET',
            'table_prefix' => 'SITEFORT_WAF_DB_TABLE_PREFIX',
        ];
        $values = [];
        $provided = false;

        foreach ( $names as $field => $constant_name ) {
            if ( ! defined( $constant_name ) ) {
                $values[ $field ] = '';
                continue;
            }

            $provided = true;
            $raw = constant( $constant_name );
            if ( ! is_scalar( $raw ) ) {
                return null;
            }

            $values[ $field ] = str_replace( "\0", '', (string) $raw );
        }

        if ( ! $provided ) {
            return null;
        }

        if (
            $values['database'] === ''
            || $values['user'] === ''
            || $values['host'] === ''
            || sitefort_waf_valid_table_prefix( $values['table_prefix'] ) === ''
        ) {
            return null;
        }

        return [
            'database'     => $values['database'],
            'user'         => $values['user'],
            'password'     => $values['password'],
            'host'         => $values['host'],
            'charset'      => $values['charset'] !== '' ? $values['charset'] : 'utf8mb4',
            'table_prefix' => $values['table_prefix'],
        ];
    }
}

if ( ! function_exists( 'sitefort_waf_wp_config_candidates' ) ) {
    /**
     * @return array<int,string>
     */
    function sitefort_waf_wp_config_candidates( string $data_dir ): array {
        $candidates = [];
        $root       = dirname( dirname( $data_dir ) );
        $primary    = $root . '/wp-config.php';
        $parent     = dirname( $root ) . '/wp-config.php';

        foreach ( [ $primary, $parent ] as $candidate ) {
            if ( is_file( $candidate ) && is_readable( $candidate ) ) {
                $real = realpath( $candidate );
                if ( is_string( $real ) && $real !== '' && ! in_array( $real, $candidates, true ) ) {
                    $candidates[] = $real;
                }
            }
        }

        return $candidates;
    }
}

if ( ! function_exists( 'sitefort_waf_parse_wp_config_credentials' ) ) {
    /**
     * @return array{database:string,user:string,password:string,host:string,charset:string,table_prefix:string}|null
     */
    function sitefort_waf_parse_wp_config_credentials( string $path ): ?array {
        $contents = @file_get_contents( $path );
        if ( ! is_string( $contents ) || $contents === '' ) {
            return null;
        }

        $database = sitefort_waf_wp_config_define( $contents, 'DB_NAME' );
        $user     = sitefort_waf_wp_config_define( $contents, 'DB_USER' );
        $password = sitefort_waf_wp_config_define( $contents, 'DB_PASSWORD' );
        $host     = sitefort_waf_wp_config_define( $contents, 'DB_HOST' );
        $charset  = sitefort_waf_wp_config_define( $contents, 'DB_CHARSET' );
        $prefix   = sitefort_waf_wp_config_variable( $contents, 'table_prefix' );

        if ( $database === '' || $user === '' || $host === '' ) {
            return null;
        }

        return [
            'database' => $database,
            'user' => $user,
            'password' => $password,
            'host' => $host,
            'charset' => $charset !== '' ? $charset : 'utf8mb4',
            'table_prefix' => $prefix,
        ];
    }
}

if ( ! function_exists( 'sitefort_waf_wp_config_define' ) ) {
    function sitefort_waf_wp_config_define( string $contents, string $name ): string {
        $pattern = '/define\s*\(\s*[\'"]' . preg_quote( $name, '/' ) . '[\'"]\s*,\s*([\'"])((?:\\\\.|(?!\1).)*)\1\s*\)/s';
        if ( preg_match( $pattern, $contents, $matches ) !== 1 ) {
            return '';
        }

        return stripcslashes( (string) $matches[2] );
    }
}

if ( ! function_exists( 'sitefort_waf_wp_config_variable' ) ) {
    function sitefort_waf_wp_config_variable( string $contents, string $name ): string {
        $pattern = '/\$' . preg_quote( $name, '/' ) . '\s*=\s*([\'"])((?:\\\\.|(?!\1).)*)\1\s*;/s';
        if ( preg_match( $pattern, $contents, $matches ) !== 1 ) {
            return '';
        }

        return stripcslashes( (string) $matches[2] );
    }
}

if ( ! function_exists( 'sitefort_waf_valid_table_prefix' ) ) {
    function sitefort_waf_valid_table_prefix( string $prefix ): string {
        $prefix = trim( $prefix );
        if ( $prefix === '' || preg_match( '/^[A-Za-z0-9_]+$/', $prefix ) !== 1 ) {
            return '';
        }

        return $prefix;
    }
}

if ( ! function_exists( 'sitefort_waf_db_table_identifier' ) ) {
    function sitefort_waf_db_table_identifier( string $prefix, string $suffix ): string {
        $table = $prefix . $suffix;
        if ( $table === '' || strlen( $table ) > 64 || preg_match( '/^[A-Za-z0-9_]+$/', $table ) !== 1 ) {
            return '';
        }

        return '`' . $table . '`';
    }
}

if ( ! function_exists( 'sitefort_waf_valid_runtime_key' ) ) {
    function sitefort_waf_valid_runtime_key( string $key ): string {
        $key = trim( $key );
        if ( $key === '' || strlen( $key ) > 64 || preg_match( '/^[A-Za-z0-9_:-]+$/', $key ) !== 1 ) {
            return '';
        }

        return $key;
    }
}

if ( ! function_exists( 'sitefort_waf_parse_db_host_parts' ) ) {
    /**
     * @return array{host:string,port:int,socket:?string}
     */
    function sitefort_waf_parse_db_host_parts( string $host ): array {
        $host = trim( $host );
        $port = 0;
        $socket = null;

        if ( $host === '' ) {
            return [
                'host' => 'localhost',
                'port' => 0,
                'socket' => null,
            ];
        }

        if ( strpos( $host, ':/' ) !== false ) {
            [ $host, $socket ] = explode( ':', $host, 2 );
            return [
                'host' => $host !== '' ? $host : 'localhost',
                'port' => 0,
                'socket' => $socket !== '' ? $socket : null,
            ];
        }

        if ( preg_match( '/^\[(.+)\](?::(\d+))?$/', $host, $matches ) === 1 ) {
            return [
                'host' => $matches[1],
                'port' => isset( $matches[2] ) ? (int) $matches[2] : 0,
                'socket' => null,
            ];
        }

        if ( substr_count( $host, ':' ) === 1 ) {
            [ $base_host, $tail ] = explode( ':', $host, 2 );
            if ( ctype_digit( $tail ) ) {
                $host = $base_host;
                $port = (int) $tail;
            }
        }

        return [
            'host' => $host !== '' ? $host : 'localhost',
            'port' => $port,
            'socket' => $socket,
        ];
    }
}

if ( ! function_exists( 'sitefort_waf_db_prepare' ) ) {
    /**
     * @param array<int,mixed> $params
     * @return \mysqli_stmt|null
     */
    function sitefort_waf_db_prepare( \mysqli $db, string $sql, string $types = '', array $params = [] ): ?\mysqli_stmt {
        $stmt = @$db->prepare( $sql );
        if ( ! $stmt instanceof \mysqli_stmt ) {
            return null;
        }

        if ( $types !== '' && $params !== [] ) {
            $bind = [ $types ];
            foreach ( $params as $index => $value ) {
                $bind[] = &$params[ $index ];
            }

            if ( ! @call_user_func_array( [ $stmt, 'bind_param' ], $bind ) ) {
                $stmt->close();
                return null;
            }
        }

        if ( ! @$stmt->execute() ) {
            $stmt->close();
            return null;
        }

        return $stmt;
    }
}

if ( ! function_exists( 'sitefort_waf_db_runtime_payload' ) ) {
    /**
     * Load one targeted runtime payload from sitefort_waf_runtime.
     *
     * @return mixed
     */
    function sitefort_waf_db_runtime_payload( array $config, string $data_dir, string $key, $default = null ) {
        static $payload_cache = [];

        $runtime_key = sitefort_waf_valid_runtime_key( $key );
        if ( $runtime_key === '' ) {
            return $default;
        }

        $context = sitefort_waf_db_context( $config, $data_dir );
        if ( $context === null ) {
            return $default;
        }

        $cache_key = $context['table_prefix'] . '|' . $runtime_key;
        $cache_payload = strpos( $runtime_key, 'sitefort_vsearch_' ) !== 0;
        if ( $cache_payload && array_key_exists( $cache_key, $payload_cache ) ) {
            return $payload_cache[ $cache_key ];
        }

        $table = sitefort_waf_db_table_identifier( $context['table_prefix'], 'sitefort_waf_runtime' );
        if ( $table === '' ) {
            if ( $cache_payload ) {
                $payload_cache[ $cache_key ] = $default;
            }
            return $default;
        }

        $stmt = sitefort_waf_db_prepare(
            $context['db'],
            "SELECT `payload`, `payload_hash`, `expires_at` FROM {$table} WHERE `runtime_key` = ? LIMIT 1",
            's',
            [ $runtime_key ]
        );
        if ( ! $stmt instanceof \mysqli_stmt ) {
            if ( $cache_payload ) {
                $payload_cache[ $cache_key ] = $default;
            }
            return $default;
        }

        $payload = null;
        $payload_hash = null;
        $expires_at = 0;
        $stmt->bind_result( $payload, $payload_hash, $expires_at );
        $row = $stmt->fetch();
        $stmt->close();

        if ( ! $row || ! is_string( $payload ) || $payload === '' ) {
            if ( $cache_payload ) {
                $payload_cache[ $cache_key ] = $default;
            }
            return $default;
        }

        $expires_at = (int) $expires_at;
        if ( $expires_at > 0 && $expires_at < time() ) {
            if ( $cache_payload ) {
                $payload_cache[ $cache_key ] = $default;
            }
            return $default;
        }

        $payload_hash = is_string( $payload_hash ) ? $payload_hash : '';
        if ( $payload_hash !== '' && ! hash_equals( $payload_hash, hash( 'sha256', $payload ) ) ) {
            if ( $cache_payload ) {
                $payload_cache[ $cache_key ] = $default;
            }
            return $default;
        }

        $decoded = @json_decode( $payload, true );
        if ( ! is_array( $decoded ) ) {
            if ( $cache_payload ) {
                $payload_cache[ $cache_key ] = $default;
            }
            return $default;
        }

        if ( $cache_payload ) {
            $payload_cache[ $cache_key ] = $decoded;
        }

        return $decoded;
    }
}

if ( ! function_exists( 'sitefort_waf_db_search_trust_cache_get' ) ) {
    /**
     * @return array{verified: bool, expires_at: int, updated_at: int, verified_at: int, last_seen_at: int}|null
     */
    function sitefort_waf_db_search_trust_cache_get( array $config, string $data_dir, string $cache_key ): ?array {
        $runtime_key = sitefort_waf_valid_runtime_key( $cache_key );
        if ( $runtime_key === '' || ! function_exists( 'sitefort_waf_db_runtime_payload' ) ) {
            return null;
        }

        $payload = sitefort_waf_db_runtime_payload( $config, $data_dir, $runtime_key, null );
        if ( ! is_array( $payload ) || ! array_key_exists( 'verified', $payload ) ) {
            return null;
        }

        if ( class_exists( '\SiteFort\Modules\Firewall\SearchTrust\SearchTrustCore' ) ) {
            return \SiteFort\Modules\Firewall\SearchTrust\SearchTrustCore::normalize_verified_search_cache_record( $payload );
        }

        return null;
    }
}

if ( ! function_exists( 'sitefort_waf_db_search_trust_cache_set' ) ) {
    function sitefort_waf_db_search_trust_cache_set( array $config, string $data_dir, string $cache_key, bool $verified, int $ttl ): bool {
        $now        = time();
        $expires_at = $now + max( 1, $ttl );

        return sitefort_waf_db_search_trust_cache_set_record(
            $config,
            $data_dir,
            $cache_key,
            \SiteFort\Modules\Firewall\SearchTrust\SearchTrustCore::create_verified_search_cache_record(
                $verified,
                $expires_at,
                $now,
                $verified ? $now : 0,
                $now
            )
        );
    }
}

if ( ! function_exists( 'sitefort_waf_db_search_trust_cache_set_record' ) ) {
    /**
     * @param array<string,mixed> $record
     */
    function sitefort_waf_db_search_trust_cache_set_record( array $config, string $data_dir, string $cache_key, array $record ): bool {
        $runtime_key = sitefort_waf_valid_runtime_key( $cache_key );
        if ( $runtime_key === '' ) {
            return false;
        }

        $context = sitefort_waf_db_context( $config, $data_dir );
        if ( $context === null ) {
            return false;
        }

        $table = sitefort_waf_db_table_identifier( $context['table_prefix'], 'sitefort_waf_runtime' );
        if ( $table === '' ) {
            return false;
        }

        $now        = time();
        $normalized_record = class_exists( '\SiteFort\Modules\Firewall\SearchTrust\SearchTrustCore' )
            ? \SiteFort\Modules\Firewall\SearchTrust\SearchTrustCore::normalize_verified_search_cache_record( $record )
            : null;
        if ( $normalized_record === null ) {
            return false;
        }

        $expires_at = max( $now + 1, (int) ( $normalized_record['expires_at'] ?? 0 ) );
        $payload    = json_encode(
            $normalized_record,
            JSON_UNESCAPED_SLASHES
        );

        if ( ! is_string( $payload ) || $payload === '' ) {
            return false;
        }

        $cleanup_stmt = sitefort_waf_db_prepare(
            $context['db'],
            "DELETE FROM {$table} WHERE `runtime_key` LIKE ? AND `expires_at` > 0 AND `expires_at` < ?",
            'si',
            [ 'sitefort_vsearch_%', $now ]
        );
        if ( $cleanup_stmt instanceof \mysqli_stmt ) {
            $cleanup_stmt->close();
        }

        $hash = hash( 'sha256', $payload );
        $stmt = sitefort_waf_db_prepare(
            $context['db'],
            "INSERT INTO {$table} (`runtime_key`, `payload`, `payload_hash`, `updated_at`, `expires_at`)
             VALUES (?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE
                `payload` = VALUES(`payload`),
                `payload_hash` = VALUES(`payload_hash`),
                `updated_at` = VALUES(`updated_at`),
                `expires_at` = VALUES(`expires_at`)",
            'sssii',
            [ $runtime_key, $payload, $hash, $now, $expires_at ]
        );

        if ( ! $stmt instanceof \mysqli_stmt ) {
            return false;
        }

        $ok = $stmt->affected_rows >= 0;
        $stmt->close();

        return $ok;
    }
}

if ( ! function_exists( 'sitefort_waf_db_search_trust_lock_acquire' ) ) {
    /**
     * @return array{db:\mysqli,lock_name:string}|null
     */
    function sitefort_waf_db_search_trust_lock_acquire( array $config, string $data_dir, string $cache_key ): ?array {
        $runtime_key = sitefort_waf_valid_runtime_key( $cache_key );
        if ( $runtime_key === '' ) {
            return null;
        }

        $context = sitefort_waf_db_context( $config, $data_dir );
        if ( $context === null ) {
            return null;
        }

        $lock_name = 'sf_vsearch_' . substr( hash( 'sha256', $runtime_key ), 0, 48 );
        $stmt = sitefort_waf_db_prepare(
            $context['db'],
            'SELECT GET_LOCK(?, 0)',
            's',
            [ $lock_name ]
        );

        if ( ! $stmt instanceof \mysqli_stmt ) {
            return null;
        }

        $result = null;
        $stmt->bind_result( $result );
        $stmt->fetch();
        $stmt->close();

        if ( (int) $result !== 1 ) {
            return null;
        }

        return [
            'db' => $context['db'],
            'lock_name' => $lock_name,
        ];
    }
}

if ( ! function_exists( 'sitefort_waf_db_search_trust_lock_release' ) ) {
    function sitefort_waf_db_search_trust_lock_release( $lock_token ): void {
        if ( ! is_array( $lock_token ) || ! ( $lock_token['db'] ?? null ) instanceof \mysqli ) {
            return;
        }

        $lock_name = (string) ( $lock_token['lock_name'] ?? '' );
        if ( $lock_name === '' ) {
            return;
        }

        $stmt = sitefort_waf_db_prepare(
            $lock_token['db'],
            'SELECT RELEASE_LOCK(?)',
            's',
            [ $lock_name ]
        );

        if ( $stmt instanceof \mysqli_stmt ) {
            $stmt->close();
        }
    }
}

if ( ! function_exists( 'sitefort_waf_db_mark_verification_nonce' ) ) {
    function sitefort_waf_db_mark_verification_nonce( array $config, string $data_dir, string $nonce, string $signature, int $timestamp, int $window ): ?bool {
        $context = sitefort_waf_db_context( $config, $data_dir );
        if ( $context === null || $context['verification_site_token'] === '' ) {
            return null;
        }

        $table = sitefort_waf_db_table_identifier( $context['table_prefix'], 'sitefort_request_nonces' );
        if ( $table === '' ) {
            return null;
        }

        $cutoff = time() - max( 1, $window );
        $delete_stmt = sitefort_waf_db_prepare(
            $context['db'],
            "DELETE FROM {$table} WHERE created_at < ? AND site_token = ?",
            'is',
            [ $cutoff, $context['verification_site_token'] ]
        );
        if ( $delete_stmt instanceof \mysqli_stmt ) {
            $delete_stmt->close();
        }

        $request_id = hash( 'sha256', $nonce . '|' . $signature . '|' . $timestamp );
        $created_at = time();
        $stmt = sitefort_waf_db_prepare(
            $context['db'],
            "INSERT IGNORE INTO {$table} (site_token, nonce, request_id, created_at) VALUES (?, ?, ?, ?)",
            'sssi',
            [ $context['verification_site_token'], $nonce, $request_id, $created_at ]
        );

        if ( ! $stmt instanceof \mysqli_stmt ) {
            return null;
        }

        $inserted = $stmt->affected_rows === 1;
        $stmt->close();

        return $inserted;
    }
}

if ( ! function_exists( 'sitefort_waf_db_runtime_payloads' ) ) {
    /** One statement, so related rows come from the same commit. */
    function sitefort_waf_db_runtime_payloads( array $config, string $data_dir, array $keys ): array {
        if ( $keys === [] || count( $keys ) > 32 ) {
            return [];
        }
        foreach ( $keys as $key ) {
            if ( ! is_string( $key ) || sitefort_waf_valid_runtime_key( $key ) !== $key ) {
                return [];
            }
        }
        $context = sitefort_waf_db_context( $config, $data_dir );
        if ( $context === null ) {
            return [];
        }
        $table = sitefort_waf_db_table_identifier( $context['table_prefix'], 'sitefort_waf_runtime' );
        if ( $table === '' ) {
            return [];
        }
        $placeholders = implode( ',', array_fill( 0, count( $keys ), '?' ) );
        $stmt = sitefort_waf_db_prepare( $context['db'],
            "SELECT `runtime_key`, `payload`, `payload_hash`, `expires_at` FROM {$table} WHERE `runtime_key` IN ({$placeholders})",
            str_repeat( 's', count( $keys ) ), array_values( $keys ) );
        if ( ! $stmt instanceof \mysqli_stmt ) {
            return [];
        }
        $key = $payload = $hash = null;
        $expires = 0;
        $stmt->bind_result( $key, $payload, $hash, $expires );
        $result = [];
        while ( $stmt->fetch() ) {
            if ( ! is_string( $payload ) || ! is_string( $hash ) || strlen( $hash ) !== 64
                || ! hash_equals( $hash, hash( 'sha256', $payload ) )
                || ( (int) $expires > 0 && (int) $expires <= time() ) ) {
                continue;
            }
            $decoded = json_decode( $payload, true );
            if ( is_array( $decoded ) ) {
                $result[ (string) $key ] = $decoded;
            }
        }
        $stmt->close();
        return $result;
    }
}

if ( ! function_exists( 'sitefort_waf_db_blocklist_lookup' ) ) {
    /** Deployed bootstraps call this by name; keep the signature. */
    function sitefort_waf_db_blocklist_lookup( array $config, string $data_dir, string $ip, string $expected_signature ): ?bool {
        if ( trim( $expected_signature ) === '' || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return null;
        }

        $packed = @inet_pton( $ip );
        if ( $packed === false || ( strlen( $packed ) !== 4 && strlen( $packed ) !== 16 ) ) {
            return false;
        }

        $key = strlen( $packed ) === 4 ? 'blocklist:4:' . bin2hex( $packed[0] ) : 'blocklist:6:' . bin2hex( substr( $packed, 0, 2 ) );
        $rows = sitefort_waf_db_runtime_payloads( $config, $data_dir, [ 'blocklist_meta', $key ] );
        $meta = $rows['blocklist_meta'] ?? null;
        if ( ! is_array( $meta ) || (int) ( $meta['range_format'] ?? 0 ) !== 3
            || ! is_string( $meta['signature'] ?? null ) || strlen( $meta['signature'] ) !== 64 ) {
            return null;
        }
        if ( ! isset( $meta['buckets'][ $key ] ) ) {
            return false;
        }

        $bucket = $rows[ $key ] ?? null;
        $ranges = is_array( $bucket ) ? base64_decode( (string) ( $bucket['r'] ?? '' ), true ) : false;
        if ( ! is_string( $ranges ) || ! hash_equals( (string) $meta['buckets'][ $key ], md5( $ranges ) ) ) {
            return null;
        }

        $half  = strlen( $packed );
        $low   = 0;
        $high  = intdiv( strlen( $ranges ), $half * 2 ) - 1;
        while ( $low <= $high ) {
            $mid = ( $low + $high ) >> 1;
            if ( strcmp( $packed, substr( $ranges, $mid * $half * 2, $half ) ) < 0 ) {
                $high = $mid - 1;
            } elseif ( strcmp( $packed, substr( $ranges, $mid * $half * 2 + $half, $half ) ) > 0 ) {
                $low = $mid + 1;
            } else {
                return true;
            }
        }

        return false;
    }
}

if ( ! function_exists( 'sitefort_waf_db_rate_limit_exceeded' ) ) {
    function sitefort_waf_db_rate_limit_exceeded( array $config, string $data_dir, string $ip, int $limit ): ?bool {
        $context = sitefort_waf_db_context( $config, $data_dir );
        if ( $context === null ) {
            return null;
        }

        $table = sitefort_waf_db_table_identifier( $context['table_prefix'], 'sitefort_rate_limits' );
        if ( $table === '' ) {
            return null;
        }

        $ip_hash        = hash( 'sha256', $ip );
        $hit_type       = 'request';
        $now            = time();
        $current_bucket = (int) floor( $now / 60 );
        $boundary_bucket = $current_bucket - 1;
        $seconds_in     = $now % 60;

        $cleanup_stmt = sitefort_waf_db_prepare(
            $context['db'],
            "DELETE FROM {$table} WHERE ip_hash = ? AND hit_type = ? AND minute_bucket < ?",
            'ssi',
            [ $ip_hash, $hit_type, $boundary_bucket ]
        );
        if ( $cleanup_stmt instanceof \mysqli_stmt ) {
            $cleanup_stmt->close();
        }

        $increment_stmt = sitefort_waf_db_prepare(
            $context['db'],
            "INSERT INTO {$table} (ip_hash, hit_type, minute_bucket, hits)
             VALUES (?, ?, ?, 1)
             ON DUPLICATE KEY UPDATE hits = hits + 1",
            'ssi',
            [ $ip_hash, $hit_type, $current_bucket ]
        );
        if ( ! $increment_stmt instanceof \mysqli_stmt ) {
            return null;
        }
        $increment_stmt->close();

        $select_stmt = sitefort_waf_db_prepare(
            $context['db'],
            "SELECT minute_bucket, hits FROM {$table}
             WHERE ip_hash = ? AND hit_type = ? AND minute_bucket >= ?
             ORDER BY minute_bucket DESC",
            'ssi',
            [ $ip_hash, $hit_type, $boundary_bucket ]
        );
        if ( ! $select_stmt instanceof \mysqli_stmt ) {
            return null;
        }

        $bucket = 0;
        $hits = 0;
        $current_hits = 0;
        $boundary_hits = 0;
        $select_stmt->bind_result( $bucket, $hits );
        while ( $select_stmt->fetch() ) {
            $bucket = (int) $bucket;
            $hits   = (int) $hits;

            if ( $bucket === $current_bucket ) {
                $current_hits = $hits;
            } elseif ( $bucket === $boundary_bucket ) {
                $boundary_hits = $hits;
            }
        }
        $select_stmt->close();

        $weighted_hits = $current_hits + (int) floor( $boundary_hits * ( 60 - $seconds_in ) / 60 );

        return $weighted_hits > $limit;
    }
}

if ( ! function_exists( 'sitefort_waf_db_log_event' ) ) {
    function sitefort_waf_db_log_event( array $config, string $data_dir, string $ip, string $attack_type, int $http_status = 403, string $rule_ref = '', int $rule_flags = 0, string $rule_endpoint = '' ): bool {
        $context = sitefort_waf_db_context( $config, $data_dir );
        if ( $context === null ) {
            return false;
        }

        $table = sitefort_waf_db_table_identifier( $context['table_prefix'], 'sitefort_firewall_events' );
        if ( $table === '' ) {
            return false;
        }

        $request_uri = sitefort_waf_trim_utf8( sitefort_waf_storage_server_value( 'REQUEST_URI' ), 500 );
        $user_agent  = sitefort_waf_trim_utf8( sitefort_waf_storage_server_value( 'HTTP_USER_AGENT' ), 500 );
        $http_method = sitefort_waf_trim_utf8( strtoupper( sitefort_waf_storage_server_value( 'REQUEST_METHOD' ) ?: 'GET' ), 10 );
        $event_time  = time();
        $user_id     = 0;
        $blog_id     = $context['blog_id'];

        $columns = 'event_time, ip_address, request_uri, http_method, http_status, attack_type, user_agent, user_id, blog_id';
        $types   = 'isssissii';
        $values  = [ $event_time, $ip, $request_uri, $http_method, $http_status, $attack_type, $user_agent, $user_id, $blog_id ];
        // Passed only when the plugin's migration added the rule columns.
        if ( $rule_ref !== '' ) {
            $columns .= ', rule_ref, rule_flags, rule_endpoint';
            $types   .= 'sis';
            array_push( $values, substr( $rule_ref, 0, 100 ), max( 0, min( 255, $rule_flags ) ), substr( $rule_endpoint, 0, 220 ) );
        }
        $stmt = sitefort_waf_db_prepare(
            $context['db'],
            "INSERT INTO {$table} ({$columns}) VALUES (" . implode( ', ', array_fill( 0, count( $values ), '?' ) ) . ')',
            $types,
            $values
        );

        if ( ! $stmt instanceof \mysqli_stmt ) {
            return false;
        }

        $ok = $stmt->affected_rows === 1;
        $stmt->close();

        return $ok;
    }
}

if ( ! function_exists( 'sitefort_waf_db_vpatch_counts' ) ) {
    /** @param array<int,array{0:string,1:string}> $events [rule_ref, outcome] pairs. */
    function sitefort_waf_db_vpatch_counts( array $config, string $data_dir, array $events ): bool {
        $context = sitefort_waf_db_context( $config, $data_dir );
        $table   = $context === null ? '' : sitefort_waf_db_table_identifier( $context['table_prefix'], 'sitefort_waf_runtime' );
        if ( $table === '' ) {
            return false;
        }
        $hour = intdiv( time(), 3600 ) * 3600;
        $ok   = true;
        foreach ( array_slice( $events, 0, 64 ) as $event ) {
            $ref     = explode( '#', (string) ( $event[0] ?? '' ), 2 )[0];
            $outcome = (string) ( $event[1] ?? '' );
            // Same checks as ExploitCounters, which never counts `blocked`.
            if ( ! preg_match( '/^SFVP-\d{4}-\d{4,6}\.\d{1,6}$/D', $ref ) || ! in_array( $outcome, [ 'matched', 'logged', 'excepted', 'admin_exempt', 'budget_skipped', 'unsupported', 'crashed', 'evaluated', 'signal_login', 'signal_user' ], true ) ) {
                continue;
            }
            // Same row as ExploitCounters::add().
            $stmt = sitefort_waf_db_prepare(
                $context['db'],
                "INSERT INTO {$table} (runtime_key, payload, payload_hash, updated_at, expires_at) VALUES (?, '1', '', ?, ?)
                 ON DUPLICATE KEY UPDATE payload = CAST(payload AS UNSIGNED) + 1, updated_at = VALUES(updated_at)",
                'sii',
                [ 'vpatch_count:' . $hour . ':' . str_replace( '.', ':', $ref ) . ':' . $outcome, time(), $hour + 7 * 86400 - 3600 ]
            );
            if ( $stmt instanceof \mysqli_stmt ) {
                $stmt->close();
            } else {
                $ok = false;
            }
        }
        return $ok;
    }
}

if ( ! function_exists( 'sitefort_waf_trim_utf8' ) ) {
    function sitefort_waf_trim_utf8( string $value, int $limit ): string {
        if ( $limit <= 0 ) {
            return '';
        }

        if ( function_exists( 'mb_substr' ) ) {
            return mb_substr( $value, 0, $limit, 'UTF-8' );
        }

        return substr( $value, 0, $limit );
    }
}
