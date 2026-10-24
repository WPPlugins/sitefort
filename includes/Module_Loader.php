<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\Interfaces\Module;

/**
 * Collects module hook declarations before registering them with WordPress.
 */
class Module_Loader {

	/**
	 * @var array<int,array{hook: string, component: mixed, callback: mixed, priority: int, accepted_args: int}>
	 */
	protected array $actions;

	/**
	 * @var array<int,array{hook: string, component: mixed, callback: mixed, priority: int, accepted_args: int}>
	 */
	protected array $filters;

	/**
	 * @var array<string,Module>
	 */
	protected array $modules;

	public function __construct() {
		$this->actions = [];
		$this->filters = [];
		$this->modules = [];
	}

	public function add_action( $hook, $component, $callback, $priority = 10, $accepted_args = 1 ): void {
		$this->actions = $this->add( $this->actions, $hook, $component, $callback, $priority, $accepted_args );
	}

	public function add_filter( $hook, $component, $callback, $priority = 10, $accepted_args = 1 ): void {
		$this->filters = $this->add( $this->filters, $hook, $component, $callback, $priority, $accepted_args );
	}

	/**
	 * @param array<int,array{hook: string, component: mixed, callback: mixed, priority: int, accepted_args: int}> $hooks
	 * @return array<int,array{hook: string, component: mixed, callback: mixed, priority: int, accepted_args: int}>
	 */
	private function add( array $hooks, $hook, $component, $callback, $priority, $accepted_args ): array {
		$hooks[] = [
			'hook'          => $hook,
			'component'     => $component,
			'callback'      => $callback,
			'priority'      => $priority,
			'accepted_args' => $accepted_args,
		];

		return $hooks;
	}

	public function load_modules( $plugin_name, $version ): void {
		$defined_modules = [
			'Scanner'       => '\SiteFort\Modules\Scanner\Scanner',
			'Firewall'      => '\SiteFort\Modules\Firewall\Firewall',
			'Hardening'     => '\SiteFort\Modules\Hardening\Hardening',
			'Vulnerability' => '\SiteFort\Modules\Vulnerability\Vulnerability',
			'Notifications' => '\SiteFort\Modules\Notifications\Notifications',
			'Cloudflare'    => '\SiteFort\Modules\Cloudflare\Cloudflare',
			'Login'         => '\SiteFort\Modules\Login\Login',
			'AuditLog'      => '\SiteFort\Modules\AuditLog\AuditLog',
			'Reporting'     => '\SiteFort\Modules\Reporting\Reporting',
			'Settings'      => '\SiteFort\Modules\Settings\Settings',
			'Cloud'         => '\SiteFort\Modules\Cloud\Cloud',
			'WhiteLabel'    => '\SiteFort\Modules\WhiteLabel\WhiteLabel',
			'TwoFactor'     => '\SiteFort\Modules\TwoFactor\TwoFactor',
			'Auth'          => '\SiteFort\Modules\Auth\Auth',
			'Headers'       => '\SiteFort\Modules\Headers\Headers',

			'Tools'         => '\SiteFort\Modules\Tools\Tools',
		];

		foreach ( $defined_modules as $module_key => $module_class_name ) {
			if ( class_exists( $module_class_name ) ) {
				try {
					$module_instance = new $module_class_name( $plugin_name, $version );

					if ( $module_instance instanceof Module ) {
						$module_instance->initialize( $this );
						$this->modules[ $module_key ] = $module_instance;
					} else {
						sitefort_log( sprintf( 'SiteFort Error: Module %s does not implement the Module interface.', $module_class_name ) );
					}
				} catch ( \Throwable $e ) {
					sitefort_log( sprintf( 'SiteFort Error: Module %s failed to initialize: %s', $module_key, $e->getMessage() ) );
				}
			} else {
				sitefort_log( "SiteFort Debug: Class {$module_class_name} not found." );
			}
		}
	}

	/**
	 * Retrieve a loaded module by its key.
	 *
	 * @param string $key Module key (e.g. 'Scanner', 'Cloud').
	 * @return Module|null The module instance, or null if not loaded.
	 */
	public function get_module( string $key ): ?Module {
		return $this->modules[ $key ] ?? null;
	}

	public function run(): void {
		$installation_jobs = InstallationScope::uses_shared_storage() ? array_fill_keys( \SiteFort\Core\Installer::scheduled_hooks(), true ) : [];
		foreach ( $this->filters as $hook_details ) {
			$callback_to_register = $hook_details['component'] === null
				? $hook_details['callback']
				: [ $hook_details['component'], $hook_details['callback'] ];

			add_filter( $hook_details['hook'], $callback_to_register, $hook_details['priority'], $hook_details['accepted_args'] );
		}

		foreach ( $this->actions as $hook_details ) {
			$callback_to_register = $hook_details['component'] === null
				? $hook_details['callback']
				: [ $hook_details['component'], $hook_details['callback'] ];
			if ( isset( $installation_jobs[ $hook_details['hook'] ] ) ) {
				$job_callback = $callback_to_register;
				$callback_to_register = static function ( ...$args ) use ( $job_callback ) {
					return InstallationScope::on_owner( $job_callback, ...$args );
				};
			}

			add_action( $hook_details['hook'], $callback_to_register, $hook_details['priority'], $hook_details['accepted_args'] );
		}
	}
}
